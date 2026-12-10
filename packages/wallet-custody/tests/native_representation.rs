//! Binding-side measurements without native execution.
//! (´verif:wdguide:custody-native-representation´)

use std::mem::{align_of, size_of};

use secp256k1_sys::{Context, Keypair, NonceFn, PublicKey, Signature, XOnlyPublicKey, types};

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
