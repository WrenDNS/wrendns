// SPDX-License-Identifier: AGPL-3.0-or-later

//! REQ: CLD-912 (spec/14 §14.12) — ECDSA P-256 with the deterministic nonce of RFC 6979, for the
//! test vectors alone: the same seed and message give the same bytes on every run, which the
//! random signer of the crate's own cryptography cannot do. Test code, never in a release build,
//! and never for a key that protects anything.

use ring::hmac;

/// A 256-bit number, least significant limb first.
type Num = [u64; 4];

const P: Num = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0,
    0xffff_ffff_0000_0001,
];
const N: Num = [
    0xf3b9_cac2_fc63_2551,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
];
const GX: Num = [
    0xf4a1_3945_d898_c296,
    0x7703_7d81_2deb_33a0,
    0xf8bc_e6e5_63a4_40f2,
    0x6b17_d1f2_e12c_4247,
];
const GY: Num = [
    0xcbb6_4068_37bf_51f5,
    0x2bce_3357_6b31_5ece,
    0x8ee7_eb4a_7c0f_9e16,
    0x4fe3_42e2_fe1a_7f9b,
];
const ONE: Num = [1, 0, 0, 0];

fn add(a: Num, b: Num) -> (Num, bool) {
    let (mut r, mut carry) = ([0; 4], false);
    for i in 0..4 {
        let (x, c1) = a[i].overflowing_add(b[i]);
        let (y, c2) = x.overflowing_add(u64::from(carry));
        (r[i], carry) = (y, c1 || c2);
    }
    (r, carry)
}

fn sub(a: Num, b: Num) -> (Num, bool) {
    let (mut r, mut borrow) = ([0; 4], false);
    for i in 0..4 {
        let (x, b1) = a[i].overflowing_sub(b[i]);
        let (y, b2) = x.overflowing_sub(u64::from(borrow));
        (r[i], borrow) = (y, b1 || b2);
    }
    (r, borrow)
}

fn less(a: Num, b: Num) -> bool {
    sub(a, b).1
}

/// `a + b` modulo `m`, for `a` and `b` below `m`.
fn plus(a: Num, b: Num, m: Num) -> Num {
    let (s, carry) = add(a, b);
    if carry || !less(s, m) { sub(s, m).0 } else { s }
}

fn minus(a: Num, b: Num, m: Num) -> Num {
    let (d, borrow) = sub(a, b);
    if borrow { add(d, m).0 } else { d }
}

fn bit(a: Num, i: usize) -> bool {
    (a[i / 64] >> (i % 64)) & 1 == 1
}

/// `a * b` modulo `m`, for `a` below `m`.
fn times(a: Num, b: Num, m: Num) -> Num {
    let mut r = [0; 4];
    for i in (0..256).rev() {
        r = plus(r, r, m);
        if bit(b, i) {
            r = plus(r, a, m);
        }
    }
    r
}

/// The inverse modulo the prime `m`: `a^(m - 2)`.
fn inverse(a: Num, m: Num) -> Num {
    let e = sub(m, [2, 0, 0, 0]).0;
    let mut r = ONE;
    for i in (0..256).rev() {
        r = times(r, r, m);
        if bit(e, i) {
            r = times(r, a, m);
        }
    }
    r
}

/// A point in Jacobian coordinates; `z` of zero is the point at infinity.
#[derive(Clone, Copy)]
struct Point {
    x: Num,
    y: Num,
    z: Num,
}

fn mul(a: Num, b: Num) -> Num {
    times(a, b, P)
}

fn double(p: Point) -> Point {
    let twice = |a| plus(a, a, P);
    let delta = mul(p.z, p.z);
    let gamma = mul(p.y, p.y);
    let beta = mul(p.x, gamma);
    let t = mul(minus(p.x, delta, P), plus(p.x, delta, P));
    let alpha = plus(twice(t), t, P);
    let x = minus(mul(alpha, alpha), twice(twice(twice(beta))), P);
    let yz = plus(p.y, p.z, P);
    let z = minus(minus(mul(yz, yz), gamma, P), delta, P);
    let y = minus(
        mul(alpha, minus(twice(twice(beta)), x, P)),
        twice(twice(twice(mul(gamma, gamma)))),
        P,
    );
    Point { x, y, z }
}

fn sum(a: Point, b: Point) -> Point {
    if a.z == [0; 4] {
        return b;
    }
    if b.z == [0; 4] {
        return a;
    }
    let (z1, z2) = (mul(a.z, a.z), mul(b.z, b.z));
    let (u1, u2) = (mul(a.x, z2), mul(b.x, z1));
    let (s1, s2) = (mul(a.y, mul(b.z, z2)), mul(b.y, mul(a.z, z1)));
    let (h, r) = (minus(u2, u1, P), minus(s2, s1, P));
    if h == [0; 4] {
        return if r == [0; 4] {
            double(a)
        } else {
            Point { z: [0; 4], ..a }
        };
    }
    let hh = mul(h, h);
    let hhh = mul(h, hh);
    let v = mul(u1, hh);
    let x = minus(minus(mul(r, r), hhh, P), plus(v, v, P), P);
    let y = minus(mul(r, minus(v, x, P)), mul(s1, hhh), P);
    let z = mul(mul(a.z, b.z), h);
    Point { x, y, z }
}

/// `k * G` in affine coordinates.
fn base_times(k: Num) -> (Num, Num) {
    let g = Point {
        x: GX,
        y: GY,
        z: ONE,
    };
    let mut r = Point { z: [0; 4], ..g };
    for i in (0..256).rev() {
        r = double(r);
        if bit(k, i) {
            r = sum(r, g);
        }
    }
    let zi = inverse(r.z, P);
    let zi2 = mul(zi, zi);
    (mul(r.x, zi2), mul(r.y, mul(zi2, zi)))
}

fn number(b: &[u8]) -> Num {
    let mut r = [0; 4];
    for (i, chunk) in b.rchunks(8).enumerate().take(4) {
        r[i] = chunk.iter().fold(0, |n, &x| (n << 8) | u64::from(x));
    }
    r
}

fn bytes(a: Num) -> [u8; 32] {
    let mut r = [0; 32];
    for (i, out) in r.chunks_mut(8).enumerate() {
        out.copy_from_slice(&a[3 - i].to_be_bytes());
    }
    r
}

/// The public key of the private scalar `d`, as the 65 bytes of the uncompressed point.
pub(crate) fn public(d: &[u8; 32]) -> Vec<u8> {
    let (x, y) = base_times(number(d));
    [&[4u8][..], &bytes(x), &bytes(y)].concat()
}

/// The signature of `msg` over SHA-256, r and s of 32 bytes each.
pub(crate) fn sign(d: &[u8; 32], msg: &[u8]) -> Vec<u8> {
    let secret = number(d);
    assert!(secret != [0; 4] && less(secret, N), "a test key");
    let reduce = |a: Num| if less(a, N) { a } else { sub(a, N).0 };
    let z = reduce(number(
        ring::digest::digest(&ring::digest::SHA256, msg).as_ref(),
    ));
    let mac = |k: &[u8], data: &[u8]| {
        hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, k), data)
            .as_ref()
            .to_vec()
    };
    let (mut k, mut v) = (vec![0u8; 32], vec![1u8; 32]);
    for round in [0u8, 1] {
        k = mac(&k, &[&v[..], &[round], d, &bytes(z)].concat());
        v = mac(&k, &v);
    }
    loop {
        v = mac(&k, &v);
        let nonce = number(&v);
        if nonce != [0; 4] && less(nonce, N) {
            let r = reduce(base_times(nonce).0);
            let s = times(inverse(nonce, N), plus(z, times(r, secret, N), N), N);
            if r != [0; 4] && s != [0; 4] {
                return [bytes(r), bytes(s)].concat();
            }
        }
        k = mac(&k, &[&v[..], &[0]].concat());
        v = mac(&k, &v);
    }
}

// REQ: CLD-912 — the signer gives the published result of RFC 6979 appendix A.2.5 (P-256,
// SHA-256, message "sample").
#[test]
fn cld_912_the_vector_signer_is_rfc_6979() {
    let h = crate::vector_judge::unhx;
    let d: [u8; 32] = h("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721")
        .try_into()
        .expect("32 bytes");
    assert_eq!(
        crate::vector_judge::hx(&public(&d)),
        "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6\
         7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
    );
    assert_eq!(
        crate::vector_judge::hx(&sign(&d, b"sample")),
        "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716\
         f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
    );
}
