// SPDX-License-Identifier: AGPL-3.0-or-later
//! Network boot: which kind of boot client sent a message, and the boot fields of a reply.
//!
//! REQ: OPS-906 (T52.2, ADR-1210; `docs/design/dhcp-options-and-v6.md` section 3). A client is
//! recognised only by what it says of itself; anything else is `None` and its reply is unchanged.

use std::net::Ipv4Addr;

use super::Packet;

/// The length of a machine identifier (option 97, RFC 4578): a type byte and 16 bytes.
pub const MACHINE_ID_LEN: usize = 17;
/// The most a file name in the header takes: 128 bytes with its closing zero.
pub const MAX_BOOT_FILE_LEN: usize = 127;
/// The most a boot URL takes (one option 67).
pub const MAX_BOOT_URL_LEN: usize = 255;

/// The kinds of network boot client a pool can answer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BootClient {
    /// A BIOS PXE ROM.
    Bios,
    /// UEFI PXE, 32-bit x86.
    UefiX86,
    /// UEFI PXE, x64.
    UefiX64,
    /// UEFI PXE, 64-bit ARM.
    UefiArm64,
    /// UEFI HTTP boot, x64.
    HttpX64,
    /// UEFI HTTP boot, 64-bit ARM.
    HttpArm64,
    /// iPXE, on any architecture.
    Ipxe,
}

impl Packet {
    /// The kind of boot client that sent this message; `None` for every other device.
    ///
    /// iPXE is tested first, because it also calls itself `PXEClient`. The architecture numbers are
    /// those of EDK2 (`MdePkg/Include/IndustryStandard/Dhcp.h`) and iPXE
    /// (`src/include/ipxe/dhcp.h`). 9 is EFI byte code there and x64 in RFC 4578's table; firmware
    /// uses both for x64.
    pub fn boot_client(&self) -> Option<BootClient> {
        // iPXE sends the four plain bytes; RFC 3004 puts a length before each class.
        if self.user_class == b"iPXE" || self.user_class == b"\x04iPXE" {
            return Some(BootClient::Ipxe);
        }
        let arch = self.arch?;
        if self.vendor_class.starts_with(b"HTTPClient") {
            return match arch {
                16 => Some(BootClient::HttpX64),
                19 => Some(BootClient::HttpArm64),
                _ => None,
            };
        }
        if self.vendor_class.starts_with(b"PXEClient") {
            return match arch {
                0 => Some(BootClient::Bios),
                6 => Some(BootClient::UefiX86),
                7 | 9 => Some(BootClient::UefiX64),
                11 => Some(BootClient::UefiArm64),
                _ => None,
            };
        }
        None
    }
}

/// What a boot client is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootReply {
    /// A file on a TFTP server: `siaddr`, the header's `file` and options 66 and 67.
    File {
        /// The server.
        server: Ipv4Addr,
        /// The file name, at most [`MAX_BOOT_FILE_LEN`] bytes.
        file: String,
    },
    /// A URL in option 67, at most [`MAX_BOOT_URL_LEN`] bytes.
    Url {
        /// The URL.
        url: String,
        /// Also send option 60 `HTTPClient`, which UEFI HTTP boot needs to take the offer.
        http_client: bool,
    },
}
