//! Address-only evidence for the admitted custody declarations.
//! (´verif:wdguide:custody-native-representation´)

use super::*;

/// Retain every declaration's address without executing it.
/// (´alg:wdguide:custody-native-representation-rust´)
/// ´test:unit:custody-native-addresses´
#[test]
#[ignore = "address-only native representation evidence"]
fn custody_native_addresses() {
    let functions = [
        context_preallocated_size as *const (),
        context_preallocated_create as *const (),
        context_randomize as *const (),
        context_preallocated_destroy as *const (),
        ec_seckey_verify as *const (),
        ec_pubkey_parse as *const (),
        ec_pubkey_create as *const (),
        ec_pubkey_serialize as *const (),
        xonly_pubkey_parse as *const (),
        keypair_create as *const (),
        keypair_xonly_pub as *const (),
        xonly_pubkey_serialize as *const (),
        ecdsa_sign as *const (),
        ecdsa_signature_serialize_compact as *const (),
        schnorrsig_sign32 as *const (),
        ecdh as *const (),
    ];
    for address in functions {
        std::hint::black_box(address);
    }
    let nonce_address: *const NonceFn = &raw const nonce_function_rfc6979;
    std::hint::black_box(nonce_address);
}
