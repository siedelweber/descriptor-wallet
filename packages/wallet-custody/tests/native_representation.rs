//! Binding-side measurements without native execution.
//! (´verif:wdguide:custody-native-representation´)

use std::mem::{align_of, size_of};

use secp256k1_sys::{Context, Keypair, NonceFn, PublicKey, Signature, XOnlyPublicKey, types};

/// Retain the selected binding's declarations in a separate test crate.
/// (´alg:wdguide:custody-native-representation-rust´)
/// ´test:integration:binding-native-addresses´
#[test]
#[ignore = "address-only native representation evidence"]
fn binding_native_addresses() {
    let functions = [
        secp256k1_sys::secp256k1_context_preallocated_size as *const (),
        secp256k1_sys::secp256k1_context_preallocated_create as *const (),
        secp256k1_sys::secp256k1_context_randomize as *const (),
        secp256k1_sys::secp256k1_context_preallocated_destroy as *const (),
        secp256k1_sys::secp256k1_ec_seckey_verify as *const (),
        secp256k1_sys::secp256k1_ec_pubkey_parse as *const (),
        secp256k1_sys::secp256k1_ec_pubkey_create as *const (),
        secp256k1_sys::secp256k1_ec_pubkey_serialize as *const (),
        secp256k1_sys::secp256k1_xonly_pubkey_parse as *const (),
        secp256k1_sys::secp256k1_keypair_create as *const (),
        secp256k1_sys::secp256k1_keypair_xonly_pub as *const (),
        secp256k1_sys::secp256k1_xonly_pubkey_serialize as *const (),
        secp256k1_sys::secp256k1_ecdsa_sign as *const (),
        secp256k1_sys::secp256k1_ecdsa_signature_serialize_compact as *const (),
        secp256k1_sys::secp256k1_schnorrsig_sign32 as *const (),
    ];
    for address in functions {
        std::hint::black_box(address);
    }
    let nonce_address: *const NonceFn = &raw const secp256k1_sys::secp256k1_nonce_function_rfc6979;
    std::hint::black_box(nonce_address);
}

/// The selected binding's public object geometry is a safe measurement.
/// (´tab:wdguide:custody-native-representation-plan´)
/// ´test:integration:binding-native-geometry´
#[test]
fn binding_native_geometry() {
    macro_rules! report {
        ($name:literal, $kind:ty) => {
            println!(
                "geometry.binding.{}.size={} align={}",
                $name,
                size_of::<$kind>(),
                align_of::<$kind>()
            );
        };
    }
    report!("Context", Context);
    report!("Keypair", Keypair);
    report!("AlignedType", types::AlignedType);
    report!("PublicKey", PublicKey);
    report!("XOnlyPublicKey", XOnlyPublicKey);
    report!("Signature", Signature);
    report!("NonceFn", NonceFn);
}
