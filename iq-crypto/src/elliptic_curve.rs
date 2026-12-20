//! Elliptic curves.

pub use ::elliptic_curve::*;

#[cfg(feature = "secp256k1")]
#[cfg_attr(docsrs, doc(cfg(feature = "secp256k1")))]
pub use k256 as secp256k1;

#[cfg(feature = "nistp256")]
#[cfg_attr(docsrs, doc(cfg(feature = "nistp256")))]
pub use p256 as nistp256;

#[cfg(feature = "nistp384")]
#[cfg_attr(docsrs, doc(cfg(feature = "nistp384")))]
pub use p384 as nistp384;
