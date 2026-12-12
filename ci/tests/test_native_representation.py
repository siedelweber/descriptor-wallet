"""Retain non-executing native representation evidence on the compute node."""

import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
PREFIX = "rustsecp256k1_v0_14_"
FUNCTIONS = (
    "context_preallocated_size",
    "context_preallocated_create",
    "context_randomize",
    "context_preallocated_destroy",
    "ec_seckey_verify",
    "ec_pubkey_parse",
    "ec_pubkey_create",
    "ec_pubkey_serialize",
    "xonly_pubkey_parse",
    "keypair_create",
    "keypair_xonly_pub",
    "xonly_pubkey_serialize",
    "ecdsa_sign",
    "ecdsa_signature_serialize_compact",
    "schnorrsig_sign32",
    "ecdh",
)
def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class NativeRepresentation(unittest.TestCase):
    """The coordinator retains all inputs and outputs, including failures."""

    def setUp(self):
        evidence = os.environ.get("NATIVE_REP_EVIDENCE")
        self.assertIsNotNone(evidence, "NATIVE_REP_EVIDENCE must name a node-only directory")
        self.evidence = Path(evidence)
        self.evidence.mkdir(parents=True, exist_ok=True)
        self.target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
        self.mutation = os.environ.get("NATIVE_REP_MUTATION", "")
        self.commands = []

    def run_tool(self, name, args, *, cwd=ROOT, check=True, input_text=None, extra_env=None):
        result = subprocess.run(
            args, cwd=cwd, input=input_text, text=True, capture_output=True, check=False,
            env={**os.environ, **(extra_env or {})}
        )
        (self.evidence / f"{name}.stdout").write_text(result.stdout)
        (self.evidence / f"{name}.stderr").write_text(result.stderr)
        self.commands.append({"name": name, "argv": args, "cwd": str(cwd), "exit": result.returncode})
        if check:
            self.assertEqual(result.returncode, 0, f"{name}: {result.stderr[-3000:]}")
        return result

    def parameter_account(self, sys_source):
        custody = (ROOT / "packages/wallet-custody/src/execution.rs").read_text()
        binding = (sys_source / "src/lib.rs").read_text()
        memory = (ROOT / "packages/wallet-secret-memory/src/wallet_key.rs").read_text()
        headers = {str(path.relative_to(sys_source)): path.read_text()
                   for path in sorted((sys_source / "depend/secp256k1/include").glob("*.h"))}
        operand_names = ("ContextAllocation", "ContextIn", "ContextInOut", "ContextSeedIn",
                         "ScalarIn", "KeypairIn", "KeypairOut", "EcdsaAdditionalIn",
                         "Bip340AuxIn", "AgreementOut", "NativeContext")
        operands = {}
        for name in operand_names:
            match = re.search(r"pub struct " + name + r"<'a>\s*\{(.*?)\n\}", memory, re.DOTALL)
            self.assertIsNotNone(match, f"missing actual operand {name}")
            operands[name] = match.group(0)
        members = {}
        for name in FUNCTIONS:
            rust = re.search(r"\bfn " + name + r"(?:<'[^>]*>)?\s*\((.*?)\)\s*(?:->\s*([^;]+))?;",
                             custody, re.DOTALL)
            bind = re.search(r"\bpub fn secp256k1_" + name + r"\s*\((.*?)\)\s*(?:->\s*([^;]+))?;",
                             binding, re.DOTALL)
            self.assertIsNotNone(rust, f"missing custody source {name}")
            self.assertIsNotNone(bind, f"missing binding source {name}")
            c_matches = []
            for path, source in headers.items():
                for start in re.finditer(r"\bSECP256K1_API\b", source):
                    statement = source[start.start():source.find(";", start.start()) + 1]
                    if re.search(r"\b" + PREFIX + name + r"\s*\(", statement):
                        c_matches.append((path, statement))
            self.assertEqual(len(c_matches), 1, f"missing unique C header prototype {name}")
            c_path, c_statement = c_matches[0]
            c_params = re.search(r"\b" + PREFIX + name + r"\s*\((.*?)\)",
                                 c_statement, re.DOTALL)
            self.assertIsNotNone(c_params)
            rust_params = [part.strip() for part in rust.group(1).split(",") if part.strip()]
            bind_params = [part.strip() for part in bind.group(1).split(",") if part.strip()]
            header_params = [part.strip() for part in c_params.group(1).split(",") if part.strip()]
            self.assertEqual(len(rust_params), len(bind_params), name)
            self.assertEqual(len(bind_params), len(header_params), name)
            parameters = []
            for index, (owned, borrowed, native) in enumerate(zip(
                    rust_params, bind_params, header_params, strict=True), 1):
                role = next((role for role in operand_names if re.search(r"\b" + role + r"\b", owned)), None)
                operand = operands.get(role, "")
                field = re.search(r"\bpointer:\s*([^,]+),", operand)
                marker = re.search(r"\bmarker:\s*(.*),", operand)
                parameters.append({
                    "index": index, "custody": owned, "binding": borrowed,
                    "c_header": native, "memory_operand_and_pointer_field": operand or None,
                    "operand_pointer_field": field.group(1).strip() if field else None,
                    "operand_loan_marker": marker.group(1).strip() if marker else None,
                    "binding_pointee_constness_mutability": borrowed.split(":", 1)[-1].strip(),
                    "c_pointee_constness_mutability": native,
                    "validity_note": ("NonNull is an explicit non-null validity premise. "
                                      if "NonNull<" in owned or "NonNull<" in borrowed else
                                      "Raw pointer has no Rust non-null premise. ")
                                     + "Opaque LLVM pointers erase pointee and constness; "
                                       "the operand marker, if any, states the Rust loan lifetime.",
                })
            return_role = next((role for role in operand_names
                                if re.search(r"\b" + role + r"\b", rust.group(2) or "")), None)
            members[name] = {
                "custody_declaration": rust.group(0), "binding_declaration": bind.group(0),
                "c_header_path": c_path, "c_header_prototype": c_statement,
                "return_custody": (rust.group(2) or "()").strip(),
                "return_binding": (bind.group(2) or "()").strip(),
                "return_memory_operand_and_pointer_field": operands.get(return_role),
                "parameters": parameters,
            }
        static = re.search(r"\bstatic nonce_function_rfc6979\s*:\s*NonceFn;", custody)
        binding_static = re.search(r"\bpub static secp256k1_nonce_function_rfc6979\s*:\s*NonceFn;", binding)
        implementation = (sys_source / "depend/secp256k1/src/secp256k1.c").read_text()
        c_static = re.search(r"\bconst rustsecp256k1_v0_14_nonce_function\s+"
                             + PREFIX + r"nonce_function_rfc6979\s*=.*?;", implementation, re.DOTALL)
        self.assertIsNotNone(static)
        self.assertIsNotNone(binding_static)
        self.assertIsNotNone(c_static)
        members["nonce_function_rfc6979"] = {
            "custody_declaration": static.group(0), "binding_declaration": binding_static.group(0),
            "c_definition": c_static.group(0),
            "type_note": "NonceFn is a function-pointer typedef, not a loaded callback value; "
                         "the C static assertion checks its six-parameter form.",
        }
        (self.evidence / "parameter-account.json").write_text(json.dumps({
            "source": "Extracted from measured custody, binding and selected headers; "
                      "review the listed parameter order, pointees, constness and loan markers.",
            "members": members,
        }, indent=2, sort_keys=True) + "\n")

    def inspect_custody_artifact(self, profile):
        """Keep the custody address test's link map available for artifact examination."""
        label = f"{profile}-lib"
        profile_args = ["--profile", "test"] if profile == "debug" else ["--profile", "bench"]
        map_path = self.evidence / f"{label}.map"
        command = ["cargo", "rustc", "-v", "-p", "wallet-custody", "--lib", *profile_args,
                   "--locked", "--offline", "--message-format=json", "--",
                   "-C", f"link-arg=-Wl,-Map={map_path}"]
        result = self.run_tool(f"cargo-{label}", command)
        artifacts = []
        for line in result.stdout.splitlines():
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if (item.get("reason") == "compiler-artifact"
                    and item.get("manifest_path", "").endswith("/packages/wallet-custody/Cargo.toml")
                    and item.get("target", {}).get("name") == "wallet_custody"):
                artifacts.append(item)
        self.assertTrue(map_path.exists(), f"missing linker map for {label}")
        self.assertTrue(map_path.stat().st_size, f"empty linker map for {label}")
        executable = next((Path(item["executable"]) for item in reversed(artifacts) if item.get("executable")), None)
        self.assertIsNotNone(executable, f"missing test executable for {label}")
        self.assertTrue(executable.exists())
        symbols = self.run_tool(f"nm-exe-{label}", ["nm", "-S", str(executable)]).stdout
        self.assertTrue(symbols.strip(), f"empty executable symbol table for {label}")
        self.run_tool(f"sections-{label}", ["readelf", "-W", "-S", str(executable)])
        relocations = self.run_tool(f"relocations-{label}", ["readelf", "-W", "-r", str(executable)]).stdout
        self.assertTrue(relocations.strip(), f"empty relocation listing for {label}")
        archives = sorted(self.target.glob(f"{profile}/build/secp256k1-sys/*/out/libsecp256k1.a"))
        self.assertTrue(archives, f"missing native archive for {label}")
        for index, archive in enumerate(archives):
            listing = self.run_tool(f"archive-nm-{label}-{index}", ["nm", "-A", "-S", str(archive)]).stdout
            self.assertTrue(listing.strip(), f"empty archive listing for {label}")
        return executable, map_path

    def scope(self, metadata, sys_source, sys_package):
        self.assertRegex(os.environ["NATIVE_REP_SOURCE_COMMIT"], r"^[0-9a-f]{40}$")
        archive = Path(os.environ["NATIVE_REP_BASE_ARCHIVE"])
        patch = Path(os.environ["NATIVE_REP_DIFF_PATH"])
        with tempfile.TemporaryDirectory(dir=self.evidence) as temporary:
            base = Path(temporary)
            with tarfile.open(archive) as source_archive:
                source_archive.extractall(base, filter="data")
            self.run_tool("base-init", ["git", "init", "-q"], cwd=base)
            self.run_tool("base-add", ["git", "add", "-A"], cwd=base)
            base_tree = self.run_tool("base-tree", ["git", "write-tree"], cwd=base).stdout.strip()
            self.assertEqual(base_tree, os.environ["NATIVE_REP_BASE_TREE"])
            shutil.rmtree(base / ".git")
            original = {str(path.relative_to(base)): sha256(path)
                        for path in base.rglob("*") if path.is_file()}
            self.run_tool("source-patch", ["git", "apply", str(patch)], cwd=base)
            reconstructed = {str(path.relative_to(base)): sha256(path)
                             for path in base.rglob("*") if path.is_file()}
            measured = {str(path.relative_to(ROOT)): sha256(path)
                        for path in ROOT.rglob("*") if path.is_file()}
            self.assertEqual(measured, reconstructed,
                             "measured source differs from the admitted commit plus its complete patch")
            changed = {path: digest for path, digest in measured.items()
                       if original.get(path) != digest}
        self.assertEqual(set(changed), {
            "Cargo.toml",
            "ci/tests/test_native_representation.py",
            "packages/wallet-custody/tests/native_representation.rs",
            "packages/wallet-secret-memory/src/wallet_key.rs",
        })
        (self.evidence / "source-identity.json").write_text(json.dumps({
            "base_commit": os.environ["NATIVE_REP_SOURCE_COMMIT"],
            "base_tree": base_tree,
            "base_archive_command": "git archive --format=tar --output=<base archive> HEAD",
            "base_archive_sha256": sha256(archive),
            "complete_diff_sha256": sha256(patch),
            "changed_files_sha256": changed,
            "all_other_files_equal_base": True,
        }, indent=2, sort_keys=True) + "\n")
        revision = self.run_tool("sys-revision", ["git", "-C", str(sys_source), "rev-parse", "HEAD"]).stdout.strip()
        tree = self.run_tool("sys-tree", ["git", "-C", str(sys_source), "rev-parse", "HEAD:secp256k1-sys"]).stdout.strip()
        self.assertEqual(revision, "bb5d882fef10d460e39992e5351e5b5095e5b429")
        expected_tree = ("0" * 40 if self.mutation == "source" else
                         "cf74f4c3d23e5ec8ccb155b13f41737e03aa5897")
        self.assertEqual(tree, expected_tree, "selected fork source tree changed")
        self.run_tool("sys-clean", ["git", "-C", str(sys_source), "diff", "--quiet", "HEAD"])
        self.parameter_account(sys_source)
        commands = {
            "rustc": ["rustc", "-vV"],
            "cargo": ["cargo", "-V"],
            "gcc": ["gcc", "-v"],
            "cc": ["cc", "-v"],
            "linker": [str(Path(self.run_tool("sysroot", ["rustc", "--print", "sysroot"]).stdout.strip())
                           / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"),
                       "-flavor", "gnu", "--version"],
            "nm": ["nm", "--version"],
            "readelf": ["readelf", "--version"],
            "cfg": ["rustc", "--print", "cfg"],
            "custody-tree": ["cargo", "tree", "-p", "wallet-custody", "-e", "normal,build", "--locked", "--offline"],
            "signing-tree": ["cargo", "tree", "-p", "wallet-signing", "-e", "normal,build", "--locked", "--offline"],
        }
        for name, args in commands.items():
            self.run_tool(name, args)
        rustc_version = (self.evidence / "rustc.stdout").read_text()
        target = re.search(r"^host: (\S+)$", rustc_version, re.MULTILINE)
        self.assertIsNotNone(target)
        self.assertEqual(target.group(1), "x86_64-unknown-linux-gnu")
        sys_node = next(node for node in metadata["resolve"]["nodes"] if node["id"] == sys_package["id"])
        self.assertEqual(sys_node["features"], [])
        identity = {
            "repository_commit": os.environ.get("NATIVE_REP_SOURCE_COMMIT", "unrecorded"),
            "sys_revision": revision,
            "sys_tree": tree,
            "lock_sha256": sha256(ROOT / "Cargo.lock"),
            "memory_source_sha256": sha256(ROOT / "packages/wallet-secret-memory/src/wallet_key.rs"),
            "custody_source_sha256": sha256(ROOT / "packages/wallet-custody/src/execution.rs"),
            "sys_manifest": str(sys_source / "Cargo.toml"),
            "sys_manifest_sha256": sha256(sys_source / "Cargo.toml"),
            "sys_binding_lib_sha256": sha256(sys_source / "src/lib.rs"),
            "sys_headers_sha256": {str(path.relative_to(sys_source)): sha256(path)
                                   for path in sorted((sys_source / "depend/secp256k1/include").glob("*.h"))},
            "sys_build_sha256": sha256(sys_source / "build.rs"),
            "sys_c_sha256": sha256(sys_source / "depend/secp256k1/src/secp256k1.c"),
            "sys_patches": {str(path.relative_to(sys_source)): sha256(path)
                            for path in sorted((sys_source / "depend").glob("*.patch"))},
            "target": target.group(1),
            "sys_features": sys_node["features"],
            "environment": {key: value for key, value in os.environ.items()
                            if key in ("CARGO_HOME", "CARGO_TARGET_DIR", "TMPDIR", "RUSTFLAGS", "CC", "CFLAGS")},
        }
        (self.evidence / "scope.json").write_text(json.dumps(identity, indent=2, sort_keys=True) + "\n")
        for name, path in {
            "Cargo.lock": ROOT / "Cargo.lock",
            "memory-wallet_key.rs": ROOT / "packages/wallet-secret-memory/src/wallet_key.rs",
            "custody-execution.rs": ROOT / "packages/wallet-custody/src/execution.rs",
            "custody-representation.rs": ROOT / "packages/wallet-custody/src/execution/representation.rs",
            "binding-representation.rs": ROOT / "packages/wallet-custody/tests/native_representation.rs",
            "representation.c": ROOT / "packages/wallet-custody/tests/native/representation.c",
        }.items():
            (self.evidence / name).write_bytes(path.read_bytes())

    def c_measurement(self, sys_source):
        for profile, cargo_profile in (("debug", "test"), ("release", "bench")):
            self.run_tool(f"clean-sys-{profile}",
                          ["cargo", "clean", "-p", "secp256k1-sys", "--profile", cargo_profile])
            build = self.run_tool(
                f"cc-{profile}-build", ["cargo", "build", "-vv", "-p", "secp256k1-sys",
                                         "--profile", cargo_profile, "--locked", "--offline"],
                extra_env={"CC_ENABLE_DEBUG_OUTPUT": "1"}
            )
            (self.evidence / f"cc-{profile}-build.log").write_text(build.stdout + build.stderr)
        source = ROOT / "packages/wallet-custody/tests/native/representation.c"
        if self.mutation == "prototype":
            altered = self.evidence / "altered-prototype.c"
            text = source.read_text()
            changed = text.replace("size_t (*)(unsigned int)", "int (*)(unsigned int)", 1)
            self.assertNotEqual(changed, text)
            altered.write_text(changed)
            source = altered
        results = {}
        for profile in ("debug", "release"):
            build_log = self.evidence / f"cc-{profile}-build.log"
            self.assertTrue(build_log.exists(), f"missing observed {profile} C build command")
            lines = [line.split("running:", 1)[1] for line in build_log.read_text().splitlines()
                     if 'running: "cc"' in line and '"depend/secp256k1/src/secp256k1.c"' in line]
            self.assertEqual(len(lines), 1, f"missing unique selected {profile} C command")
            actual = shlex.split(lines[0])
            self.assertEqual(actual[0], "cc")
            flags = actual[1:actual.index("-o")]
            args = ["cc"]
            for index, flag in enumerate(flags):
                if index and flags[index - 1] == "-I":
                    args.append(str(sys_source / flag))
                else:
                    args.append(flag)
            required = ("SECP256K1_STATIC=1", "ENABLE_MODULE_ECDH=1",
                        "ENABLE_MODULE_SCHNORRSIG=1", "ENABLE_MODULE_EXTRAKEYS=1",
                        "ENABLE_MODULE_ELLSWIFT=1", "ENABLE_MODULE_MUSIG=1",
                        "ECMULT_WINDOW_SIZE=15", "COMB_BLOCKS=43", "COMB_TEETH=6",
                        "USE_EXTERNAL_DEFAULT_CALLBACKS=1")
            for define in required:
                self.assertIn(f"-D{define}", args)
            self.assertFalse(any("LOWMEMORY" in value or "RECOVERY" in value for value in args))
            preprocessed = self.run_tool(f"c-preprocessed-{profile}", [*args, "-E", str(source)])
            (self.evidence / f"representation-{profile}.i").write_text(preprocessed.stdout)
            obj = self.evidence / f"representation-{profile}.o"
            self.run_tool(f"c-object-{profile}", [*args, "-c", str(source), "-o", str(obj)])
            nm = self.run_tool(f"c-nm-{profile}", ["nm", "-S", "--size-sort", str(obj)]).stdout
            values = {}
            for line in nm.splitlines():
                parts = line.split()
                if len(parts) == 4 and parts[-1].startswith("wallet_native_rep_"):
                    values[parts[-1]] = int(parts[1], 16)
            self.assertEqual(len(values), 12, f"missing C geometry symbols: {profile}: {values}")
            results[profile] = (values, obj)
        self.assertEqual(results["debug"][0], results["release"][0])
        (self.evidence / "c-geometry.json").write_text(json.dumps(
            {name: values for name, (values, _) in results.items()}, indent=2, sort_keys=True
        ) + "\n")
        return results

    def geometry(self):
        for name, args in {
            "memory-geometry": ["cargo", "test", "-p", "wallet-secret-memory", "wallet_native_geometry", "--locked", "--offline", "--", "--nocapture"],
            "memory-accounting": ["cargo", "test", "-p", "wallet-secret-memory", "wallet_workspace_accounting", "--locked", "--offline", "--", "--nocapture"],
            "memory-mapping": ["cargo", "test", "-p", "wallet-secret-memory", "wallet_workspace_cases", "--locked", "--offline", "--", "--nocapture"],
            "binding-geometry": ["cargo", "test", "-p", "wallet-custody", "--test", "native_representation", "binding_native_geometry", "--locked", "--offline", "--", "--nocapture"],
        }.items():
            self.run_tool(name, args)
        normal = self.run_tool(
            "memory-mapping-normal",
            ["cargo", "test", "-p", "wallet-secret-memory", "wallet_key::tests::wallet_workspace_cases",
             "--locked", "--offline", "--", "--exact", "--nocapture"],
            extra_env={"WALLET_WORKSPACE_CASE": "normal"}
        )
        mapping = re.search(
            r"mapping\.memory\.context_alignment=(\d+) keypair_offset=(\d+) seed_offset=(\d+) auxiliary_offset=(\d+)",
            normal.stdout
        )
        accounting = re.search(
            r"accounting\.memory\.context_extent=(\d+) keypair_offset=(\d+) seed_offset=(\d+) auxiliary_offset=(\d+) total=(\d+) page_charge=(\d+)",
            (self.evidence / "memory-accounting.stdout").read_text()
        )
        self.assertIsNotNone(mapping)
        self.assertIsNotNone(accounting)
        self.assertEqual(int(mapping.group(1)), 0)
        self.assertEqual(mapping.group(2, 3, 4), accounting.group(2, 3, 4))
        values = {}
        for name in ("memory-geometry", "binding-geometry"):
            output = (self.evidence / f"{name}.stdout").read_text()
            for match in re.finditer(r"geometry\.(memory|binding)\.(\w+)\.size=(\d+) align=(\d+)", output):
                values[f"{match.group(1)}.{match.group(2)}"] = [int(match.group(3)), int(match.group(4))]
        self.assertEqual(len(values), 12, f"missing Rust geometry: {values}")
        (self.evidence / "rust-geometry.json").write_text(json.dumps(values, indent=2, sort_keys=True) + "\n")
        return values

    def test_native_representation(self):
        """´test:integration:test-native-representation´"""
        try:
            metadata = json.loads(self.run_tool(
                "metadata", ["cargo", "metadata", "--format-version", "1", "--locked",
                             "--offline", "--filter-platform", "x86_64-unknown-linux-gnu"]
            ).stdout)
            sys_package = next(item for item in metadata["packages"] if item["name"] == "secp256k1-sys")
            self.assertIn("bb5d882fef10d460e39992e5351e5b5095e5b429", sys_package["source"])
            sys_source = Path(sys_package["manifest_path"]).parent
            self.scope(metadata, sys_source, sys_package)

            c_results = self.c_measurement(sys_source)
            c_geometry = c_results["debug"][0]
            rust_geometry = self.geometry()
            expected = {
                "keypair": "memory.Keypair",
                "public_key": "binding.PublicKey", "xonly_public_key": "binding.XOnlyPublicKey",
                "signature": "binding.Signature",
            }
            for c_name, rust_name in expected.items():
                self.assertEqual(c_geometry[f"wallet_native_rep_{c_name}_size"], rust_geometry[rust_name][0], c_name)
                self.assertEqual(c_geometry[f"wallet_native_rep_{c_name}_align"], rust_geometry[rust_name][1], c_name)
            self.assertEqual(rust_geometry["memory.Keypair"], rust_geometry["binding.Keypair"])
            unit_size, unit_align = rust_geometry["memory.NativeAlignedUnit"]
            self.assertEqual([unit_size, unit_align], rust_geometry["binding.AlignedType"])
            self.assertEqual(unit_size, unit_align)
            self.assertLessEqual(c_geometry["wallet_native_rep_context_size"], 14 * unit_size)
            self.assertEqual(rust_geometry["memory.Context"], rust_geometry["binding.Context"])
            self.assertGreaterEqual(unit_align, c_geometry["wallet_native_rep_context_align"])
            self.assertGreaterEqual(unit_align, c_geometry["wallet_native_rep_max_align_align"])
            self.assertGreaterEqual(unit_align, c_geometry["wallet_native_rep_keypair_align"])
            seed_width = 33 if self.mutation == "geometry" else 32
            self.assertEqual(rust_geometry["memory.NativeContextSeed"], [seed_width, 1])
            self.assertEqual(rust_geometry["memory.NativeSigningAux"], [32, 1])
            self.assertTrue(all(obj.stat().st_size for _, obj in c_results.values()),
                            "empty C measurement object")
            for profile, (_, measurement_object) in c_results.items():
                _, linker_map = self.inspect_custody_artifact(profile)
                map_text = linker_map.read_text()
                exe_symbols = (self.evidence / f"nm-exe-{profile}-lib.stdout").read_text()
                self.assertNotIn(str(measurement_object), map_text, f"{profile}: measurement object linked")
                for text in (map_text, exe_symbols):
                    self.assertNotIn("wallet_native_rep_", text, f"{profile}: measurement symbol linked")
            self.assertIn(self.mutation, ("", "prototype", "geometry", "source"))
        finally:
            (self.evidence / "commands.json").write_text(json.dumps(self.commands, indent=2) + "\n")
