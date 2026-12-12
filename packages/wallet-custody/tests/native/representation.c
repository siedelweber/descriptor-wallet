#include <stddef.h>
#include <src/secp256k1.c>
#include <secp256k1.h>
#include <secp256k1_preallocated.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>
#include <secp256k1_ecdh.h>

/* Compiled shape and prototype measurements only. The object is never linked.
 * (´spec:wdguide:custody-native-representation-c´) */

/* Check the target C premises of the binding's size_t alias.
 * (´verif:wdguide:custody-native-target-checks´) */
_Static_assert(sizeof(size_t) == sizeof(void *), "size_t and pointer size differ");
_Static_assert(_Alignof(size_t) == _Alignof(void *),
               "size_t and pointer alignment differ");

typedef rustsecp256k1_v0_14_context Ctx;
typedef rustsecp256k1_v0_14_pubkey Pk;
typedef rustsecp256k1_v0_14_xonly_pubkey Xpk;
typedef rustsecp256k1_v0_14_keypair Kp;
typedef rustsecp256k1_v0_14_ecdsa_signature Sig;
typedef rustsecp256k1_v0_14_nonce_function NonceFn;

/* Roster row: context_preallocated_size. */
_Static_assert(__builtin_types_compatible_p(
    __typeof__(&rustsecp256k1_v0_14_context_preallocated_size),
    size_t (*)(unsigned int)), "context_preallocated_size");

/* Roster row: context_preallocated_create. */
_Static_assert(__builtin_types_compatible_p(
    __typeof__(&rustsecp256k1_v0_14_context_preallocated_create),
    Ctx *(*)(void *, unsigned int)), "context_preallocated_create");

/* Roster row: context_randomize. */
_Static_assert(__builtin_types_compatible_p(
    __typeof__(&rustsecp256k1_v0_14_context_randomize),
    int (*)(Ctx *, const unsigned char *)), "context_randomize");

/* Roster row: context_preallocated_destroy. */
_Static_assert(__builtin_types_compatible_p(
    __typeof__(&rustsecp256k1_v0_14_context_preallocated_destroy),
    void (*)(Ctx *)), "context_preallocated_destroy");

/* Roster row: ec_seckey_verify. */
_Static_assert(__builtin_types_compatible_p(
    __typeof__(&rustsecp256k1_v0_14_ec_seckey_verify),
    int (*)(const Ctx *, const unsigned char *)), "ec_seckey_verify");

/* Roster row: ec_pubkey_parse. */
_Static_assert(__builtin_types_compatible_p(
    __typeof__(&rustsecp256k1_v0_14_ec_pubkey_parse),
    int (*)(const Ctx *, Pk *, const unsigned char *, size_t)), "ec_pubkey_parse");

/* Roster row: ec_pubkey_create. */
_Static_assert(__builtin_types_compatible_p(
    __typeof__(&rustsecp256k1_v0_14_ec_pubkey_create),
    int (*)(const Ctx *, Pk *, const unsigned char *)), "ec_pubkey_create");

/* Roster row: ec_pubkey_serialize. */
_Static_assert(__builtin_types_compatible_p(
    __typeof__(&rustsecp256k1_v0_14_ec_pubkey_serialize),
    int (*)(const Ctx *, unsigned char *, size_t *, const Pk *, unsigned int)),
    "ec_pubkey_serialize");

/* Roster row: xonly_pubkey_parse. */
_Static_assert(__builtin_types_compatible_p(
    __typeof__(&rustsecp256k1_v0_14_xonly_pubkey_parse),
    int (*)(const Ctx *, Xpk *, const unsigned char *)), "xonly_pubkey_parse");

/* Roster row: keypair_create. */
_Static_assert(__builtin_types_compatible_p(
    __typeof__(&rustsecp256k1_v0_14_keypair_create),
    int (*)(const Ctx *, Kp *, const unsigned char *)), "keypair_create");

/* Roster row: keypair_xonly_pub. */
_Static_assert(__builtin_types_compatible_p(
    __typeof__(&rustsecp256k1_v0_14_keypair_xonly_pub),
    int (*)(const Ctx *, Xpk *, int *, const Kp *)), "keypair_xonly_pub");

/* Roster row: xonly_pubkey_serialize. */
_Static_assert(__builtin_types_compatible_p(
    __typeof__(&rustsecp256k1_v0_14_xonly_pubkey_serialize),
    int (*)(const Ctx *, unsigned char *, const Xpk *)), "xonly_pubkey_serialize");

/* Roster row: ecdsa_sign. */
_Static_assert(__builtin_types_compatible_p(
    __typeof__(&rustsecp256k1_v0_14_ecdsa_sign),
    int (*)(const Ctx *, Sig *, const unsigned char *, const unsigned char *,
            NonceFn, const void *)), "ecdsa_sign");

/* Roster row: nonce_function_rfc6979 is checked against its definition here;
 * depend/secp256k1.h.patch removes its header declaration. */
_Static_assert(__builtin_types_compatible_p(
    rustsecp256k1_v0_14_nonce_function,
    int (*)(unsigned char *, const unsigned char *, const unsigned char *,
            const unsigned char *, void *, unsigned int)), "nonce_function");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(rustsecp256k1_v0_14_nonce_function_rfc6979),
    rustsecp256k1_v0_14_nonce_function), "nonce_function_rfc6979");

/* Roster row: ecdsa_signature_serialize_compact. */
_Static_assert(__builtin_types_compatible_p(
    __typeof__(&rustsecp256k1_v0_14_ecdsa_signature_serialize_compact),
    int (*)(const Ctx *, unsigned char *, const Sig *)),
    "ecdsa_signature_serialize_compact");

/* Roster row: schnorrsig_sign32. */
_Static_assert(__builtin_types_compatible_p(
    __typeof__(&rustsecp256k1_v0_14_schnorrsig_sign32),
    int (*)(const Ctx *, unsigned char *, const unsigned char *, const Kp *,
            const unsigned char *)), "schnorrsig_sign32");

/* Roster row: ecdh. */
_Static_assert(__builtin_types_compatible_p(
    __typeof__(&rustsecp256k1_v0_14_ecdh),
    int (*)(const Ctx *, unsigned char *, const Pk *, const unsigned char *,
            rustsecp256k1_v0_14_ecdh_hash_function, void *)), "ecdh");

#define WALLET_NATIVE_MEASURE(name, type)                                      \
    unsigned char wallet_native_rep_##name##_size[sizeof(type)];             \
    unsigned char wallet_native_rep_##name##_align[_Alignof(type)]

WALLET_NATIVE_MEASURE(context, Ctx);
WALLET_NATIVE_MEASURE(keypair, Kp);
WALLET_NATIVE_MEASURE(public_key, Pk);
WALLET_NATIVE_MEASURE(xonly_public_key, Xpk);
WALLET_NATIVE_MEASURE(signature, Sig);
WALLET_NATIVE_MEASURE(max_align, max_align_t);
