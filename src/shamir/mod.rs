//! GF(2^8) üzerinde Shamir Secret Sharing (k-of-n) gerçeklemesi.
//!
//! Özellikler:
//! - İndirgenemez polinom: `x^8 + x^4 + x^3 + x + 1` (`0x11B`, AES cismi).
//! - Lookup tablosu yerine doğrudan cebirsel çarpma ve Fermat tersi (`x^254`)
//!   kullanılır; böylece gizli veriye bağlı bellek erişimi (cache-timing) önlenir.
//! - Tüm geçici polinom katsayıları `Zeroizing` ile bellekten temizlenir.

pub mod share;

use std::collections::HashSet;
use std::ops::Deref;

use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::Zeroizing;

use crate::error::{CyopgError, Result};

/// AES indirgenemez polinomunun düşük 8 biti (`x^8 + x^4 + x^3 + x + 1`).
const GF_POLY: u8 = 0x1B;

/// GF(2^8) toplama (XOR).
#[inline]
fn gf_add(a: u8, b: u8) -> u8 {
    a ^ b
}

/// GF(2^8) çarpma — sabit zamanlı bit döngüsü (lookup tablosuz).
#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut result = 0u8;
    for _ in 0..8 {
        let mask = 0u8.wrapping_sub(b & 1);
        result ^= a & mask;
        let carry = a & 0x80;
        a <<= 1;
        let poly_mask = 0u8.wrapping_sub((carry != 0) as u8);
        a ^= GF_POLY & poly_mask;
        b >>= 1;
    }
    result
}

/// GF(2^8) üs alma (`base^exp`).
#[inline]
fn gf_pow(mut base: u8, mut exp: u8) -> u8 {
    let mut result = 1u8;
    while exp > 0 {
        if exp & 1 == 1 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    result
}

/// GF(2^8) çarpımsal tersi (Fermat küçük teoremi: `a^{-1} = a^{254}`).
#[inline]
fn gf_inv(a: u8) -> Result<u8> {
    if a == 0 {
        return Err(CyopgError::InvalidShamirParam(
            "GF(256) içinde 0'ın tersi tanımsızdır".into(),
        ));
    }
    Ok(gf_pow(a, 254))
}

/// GF(2^8) bölme (`a / b`).
#[inline]
fn gf_div(a: u8, b: u8) -> Result<u8> {
    Ok(gf_mul(a, gf_inv(b)?))
}

/// Polinomu Horner şemasıyla `x` noktasında değerlendirir.
/// `coeffs[0]` sabit terim (gizli bayt), `coeffs[k-1]` en yüksek dereceli katsayıdır.
fn eval_polynomial(coeffs: &[u8], x: u8) -> u8 {
    let mut acc = 0u8;
    for &c in coeffs.iter().rev() {
        acc = gf_add(gf_mul(acc, x), c);
    }
    acc
}

/// Bir sırrı `threshold`-of-`total` (k-of-n) ham paylara böler.
///
/// Dönen her eleman `(index, data)` çiftidir (`index` 1..=total).
pub fn split_secret(
    secret: &[u8],
    threshold: u8,
    total: u8,
) -> Result<Vec<(u8, Zeroizing<Vec<u8>>)>> {
    if secret.is_empty() {
        return Err(CyopgError::InvalidShamirParam("sır boş olamaz".into()));
    }
    if threshold < 2 {
        return Err(CyopgError::InvalidShamirParam(
            "eşik (k) en az 2 olmalıdır".into(),
        ));
    }
    if threshold > total {
        return Err(CyopgError::InvalidShamirParam(format!(
            "eşik (k={threshold}) toplam pay sayısından (n={total}) büyük olamaz"
        )));
    }
    // total u8 olduğu için en fazla 255 olur (1..=255 aralığında 0 index asla kullanılmaz).

    let mut shares: Vec<(u8, Zeroizing<Vec<u8>>)> = (1..=total)
        .map(|idx| (idx, Zeroizing::new(Vec::with_capacity(secret.len()))))
        .collect();

    let mut coeffs = Zeroizing::new(vec![0u8; threshold as usize]);

    for &secret_byte in secret {
        coeffs[0] = secret_byte;
        if coeffs.len() > 1 {
            OsRng.fill_bytes(&mut coeffs[1..]);
        }

        for (idx, buf) in &mut shares {
            buf.push(eval_polynomial(&coeffs, *idx));
        }
    }

    Ok(shares)
}

/// En az `threshold` adet `(index, data)` payını Lagrange interpolasyonu ile
/// `x = 0` noktasında birleştirerek özgün sırrı geri oluşturur.
pub fn combine_shares<T>(shares: &[(u8, T)], threshold: u8) -> Result<Zeroizing<Vec<u8>>>
where
    T: Deref,
    T::Target: AsRef<[u8]>,
{
    if threshold < 2 {
        return Err(CyopgError::InvalidShamirParam(
            "eşik (k) en az 2 olmalıdır".into(),
        ));
    }
    if shares.len() < threshold as usize {
        return Err(CyopgError::InsufficientShares {
            required: threshold,
            available: shares.len(),
        });
    }

    // Sadece ilk `k` benzersiz geçerli payı kullan.
    let active = &shares[..threshold as usize];
    let secret_len = active[0].1.deref().as_ref().len();
    if secret_len == 0 {
        return Err(CyopgError::InvalidShamirParam("pay verisi boş".into()));
    }

    let mut seen = HashSet::new();
    for (idx, data) in active {
        if *idx == 0 {
            return Err(CyopgError::InvalidShamirParam(
                "pay indeksi 0 olamaz".into(),
            ));
        }
        if !seen.insert(*idx) {
            return Err(CyopgError::InvalidShamirParam(format!(
                "yinelenen pay indeksi: {idx}"
            )));
        }
        if data.deref().as_ref().len() != secret_len {
            return Err(CyopgError::InvalidShamirParam(
                "tüm payların veri uzunluğu eşit olmalıdır".into(),
            ));
        }
    }

    // x=0 noktasındaki Lagrange baz katsayılarını bir kez hesapla.
    let mut lagrange = vec![0u8; active.len()];
    for (j, (xj, _)) in active.iter().enumerate() {
        let mut num = 1u8;
        let mut den = 1u8;
        for (m, (xm, _)) in active.iter().enumerate() {
            if j == m {
                continue;
            }
            num = gf_mul(num, *xm);
            den = gf_mul(den, gf_add(*xm, *xj));
        }
        lagrange[j] = gf_div(num, den)?;
    }

    let mut secret = Zeroizing::new(vec![0u8; secret_len]);
    for byte_pos in 0..secret_len {
        let mut acc = 0u8;
        for (j, (_, data)) in active.iter().enumerate() {
            acc = gf_add(acc, gf_mul(data.deref().as_ref()[byte_pos], lagrange[j]));
        }
        secret[byte_pos] = acc;
    }

    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf_inverse_roundtrip() {
        for x in 1u8..=255 {
            let inv = gf_inv(x).unwrap();
            assert_eq!(gf_mul(x, inv), 1, "x={x} tersi hatalı");
        }
    }

    #[test]
    fn split_and_combine_all_3_of_5_combinations() {
        let secret: [u8; 32] = [
            0x00, 0x01, 0x10, 0x55, 0xAA, 0xFF, 0x42, 0x13, 0x37, 0x99, 0xDE, 0xAD, 0xBE, 0xEF,
            0xCA, 0xFE, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x9A, 0xBC, 0xCD, 0xEF,
            0xFE, 0xDC, 0xBA, 0x98,
        ];
        let shares = split_secret(&secret, 3, 5).unwrap();
        assert_eq!(shares.len(), 5);

        for i in 0..5 {
            for j in (i + 1)..5 {
                for k in (j + 1)..5 {
                    let subset = vec![shares[i].clone(), shares[j].clone(), shares[k].clone()];
                    let recovered = combine_shares(&subset, 3).unwrap();
                    assert_eq!(&recovered[..], &secret[..]);
                }
            }
        }
    }

    #[test]
    fn two_shares_cannot_reconstruct_three_of_five() {
        let secret = [0xABu8; 32];
        let shares = split_secret(&secret, 3, 5).unwrap();
        let err = combine_shares(&shares[..2], 3).unwrap_err();
        assert!(matches!(err, CyopgError::InsufficientShares { .. }));
    }
}
