// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: AGT-904 (T59.2; ADR-1149; design sections 3, 4 and 10.4) - the hand-written reader of the
//! model API's server-sent events (Q11: no new crate). It is fed bytes as they arrive and returns
//! whole events. One event, with its field names and line ends, is at most [`MAX_EVENT`] bytes:
//! past that the reader fails instead of growing, so a peer cannot make the node hold more than
//! about 1 MiB per stream however it splits its lines.

/// The largest event the reader holds (design section 10.4).
pub(crate) const MAX_EVENT: usize = 1 << 20;

/// One server-sent event: its `event:` name (empty when none was given) and its `data:` lines
/// joined with `\n`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Event {
    pub event: String,
    pub data: String,
}

/// The reader failed: the stream is no longer usable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SseError {
    /// An event (or a line still without its end) passed [`MAX_EVENT`] bytes.
    TooLarge,
    /// The bytes of a line are not UTF-8.
    NotUtf8,
}

/// The incremental reader.
#[derive(Debug, Default)]
pub(crate) struct Reader {
    /// Bytes of the current line not yet ended.
    line: Vec<u8>,
    /// The current event's name and data so far.
    event: String,
    data: String,
    has_data: bool,
    /// Bytes counted against [`MAX_EVENT`] for the current event (its lines and their ends).
    size: usize,
    /// The previous byte was a CR, so an LF right after it ends nothing.
    after_cr: bool,
}

impl Reader {
    /// Feeds bytes; every event they complete is pushed to `out` in order.
    pub(crate) fn feed(&mut self, bytes: &[u8], out: &mut Vec<Event>) -> Result<(), SseError> {
        for &b in bytes {
            if self.after_cr {
                self.after_cr = false;
                if b == b'\n' {
                    continue;
                }
            }
            match b {
                b'\r' | b'\n' => {
                    self.after_cr = b == b'\r';
                    self.size += 1;
                    if self.size > MAX_EVENT {
                        return Err(SseError::TooLarge);
                    }
                    self.end_line(out)?;
                }
                _ => {
                    self.size += 1;
                    if self.size > MAX_EVENT {
                        return Err(SseError::TooLarge);
                    }
                    self.line.push(b);
                }
            }
        }
        Ok(())
    }

    fn end_line(&mut self, out: &mut Vec<Event>) -> Result<(), SseError> {
        let line = std::mem::take(&mut self.line);
        if line.is_empty() {
            // A blank line dispatches the event (an event with no data is dropped, as the
            // event-stream format says).
            if self.has_data {
                out.push(Event {
                    event: std::mem::take(&mut self.event),
                    data: std::mem::take(&mut self.data),
                });
            } else {
                self.event.clear();
            }
            self.has_data = false;
            self.size = 0;
            return Ok(());
        }
        let line = String::from_utf8(line).map_err(|_| SseError::NotUtf8)?;
        if line.starts_with(':') {
            return Ok(()); // a comment
        }
        let (field, value) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line.as_str(), ""),
        };
        match field {
            "event" => {
                self.event.clear();
                self.event.push_str(value);
            }
            "data" => {
                if self.has_data {
                    self.data.push('\n');
                }
                self.data.push_str(value);
                self.has_data = true;
            }
            _ => {} // `id`, `retry` and unknown fields mean nothing here
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_all(chunks: &[&[u8]]) -> Result<Vec<Event>, SseError> {
        let mut r = Reader::default();
        let mut out = Vec::new();
        for c in chunks {
            r.feed(c, &mut out)?;
        }
        Ok(out)
    }

    #[test]
    fn agt_904_events_split_anywhere() {
        let text = b"event: message_start\ndata: {\"a\":1}\n\n: comment\nevent: ping\ndata: {}\r\n\r\nevent: x\r\ndata: a\r\ndata: b\r\rdata: lone\n\n";
        let whole = read_all(&[text]).unwrap();
        // One byte at a time gives the same events.
        let bytes: Vec<&[u8]> = text.chunks(1).collect();
        assert_eq!(read_all(&bytes).unwrap(), whole);
        assert_eq!(
            whole,
            [
                Event {
                    event: "message_start".into(),
                    data: "{\"a\":1}".into()
                },
                Event {
                    event: "ping".into(),
                    data: "{}".into()
                },
                Event {
                    event: "x".into(),
                    data: "a\nb".into()
                },
                Event {
                    event: String::new(),
                    data: "lone".into()
                },
            ]
        );
    }

    #[test]
    fn agt_904_event_without_data_is_dropped() {
        assert_eq!(
            read_all(&[b"event: only\n\n"]).unwrap(),
            Vec::<Event>::new()
        );
    }

    #[test]
    fn agt_904_an_event_is_at_most_one_mib() {
        // A line that never ends.
        let big = vec![b'a'; MAX_EVENT + 1];
        assert_eq!(read_all(&[b"data: ", &big]), Err(SseError::TooLarge));
        // Many short data lines in one event.
        let line = b"data: 0123456789012345678901234567890123456789\n";
        let mut r = Reader::default();
        let mut out = Vec::new();
        let mut err = None;
        for _ in 0..(MAX_EVENT / line.len() + 2) {
            if let Err(e) = r.feed(line, &mut out) {
                err = Some(e);
                break;
            }
        }
        assert_eq!(err, Some(SseError::TooLarge));
        // An event just under the limit is read, and the count starts again after it.
        let mut r = Reader::default();
        let payload = vec![b'b'; MAX_EVENT - 16];
        let mut out = Vec::new();
        r.feed(b"data: ", &mut out).unwrap();
        r.feed(&payload, &mut out).unwrap();
        r.feed(b"\n\n", &mut out).unwrap();
        r.feed(b"data: again\n\n", &mut out).unwrap();
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn agt_904_not_utf8_fails() {
        assert_eq!(read_all(&[b"data: \xff\n\n"]), Err(SseError::NotUtf8));
    }
}
