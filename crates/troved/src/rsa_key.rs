use rsa::{BoxedUint, PrivateKey};

/// Reconstruct an imported two-prime RSA key from unsigned big-endian components.
pub(crate) fn from_components(
    n: &[u8],
    e: &[u8],
    d: &[u8],
    p: &[u8],
    q: &[u8],
) -> Option<PrivateKey> {
    let modulus_bits = u32::try_from(n.len()).ok()?.checked_mul(8)?;
    let decode_secret = |bytes| BoxedUint::from_be_slice(bytes, modulus_bits).ok();

    // Imported keys can have unequal prime widths. Size secret components
    // from the public modulus for every key.
    PrivateKey::from_components_with_wide_primes(
        BoxedUint::from_be_slice_vartime(n),
        BoxedUint::from_be_slice_vartime(e),
        decode_secret(d)?,
        vec![decode_secret(p)?, decode_secret(q)?],
    )
    .ok()
}
