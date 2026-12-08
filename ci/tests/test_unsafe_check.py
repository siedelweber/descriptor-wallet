"""Source-data controls for the unsafe correspondence command."""

from __future__ import annotations

from contextlib import redirect_stdout
import importlib.util
import io
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "unsafe-check.py"
SPEC = importlib.util.spec_from_file_location("unsafe_check", SCRIPT)
CHECKER = importlib.util.module_from_spec(SPEC)
import sys
sys.modules[SPEC.name] = CHECKER
SPEC.loader.exec_module(CHECKER)
BASE = Path(__file__).parent / "unsafe-check" / "base"
SOURCE = (BASE / "source.rs.txt").read_bytes()
CARGO = (BASE / "Cargo.toml.txt").read_bytes()
INVENTORY = (BASE / "inventory.toml.txt").read_bytes()
LABELS = (BASE / "local-labels.toml.txt").read_bytes()
REPORT = (BASE / "check-result.json.txt").read_bytes()
EXTERN = BASE.parent / "extern"
EXTERN_SOURCE = (EXTERN / "source.rs.txt").read_bytes()
EXTERN_CARGO = (EXTERN / "Cargo.toml.txt").read_bytes()
EXTERN_MEMBER = (EXTERN / "member.toml.txt").read_bytes()
EXTERN_INVENTORY = (EXTERN / "inventory.toml.txt").read_bytes()
EXTERN_LABELS = (EXTERN / "local-labels.toml.txt").read_bytes()
EXTERN_REPORT = (EXTERN / "check-result.json.txt").read_bytes()
ABSENT = object()


class FakeRunner:
    def __init__(self, labels=LABELS, report=REPORT, check_status=0,
                 export_status=0, git_status=0, change=None):
        self.labels = labels
        self.report = report
        self.check_status = check_status
        self.export_status = export_status
        self.git_status = git_status
        self.change = change

    def __call__(self, args, root):
        if args[:2] == ["git", "rev-parse"]:
            return SimpleNamespace(returncode=self.git_status,
                                   stdout=(str(root) + "\n").encode(), stderr=b"")
        if args[:2] == ["git", "ls-files"]:
            paths = [path.relative_to(root).as_posix() for path in root.rglob("*")
                     if path.is_file() or path.is_symlink()]
            return SimpleNamespace(returncode=self.git_status,
                                   stdout=b"\0".join(path.encode() for path in paths) + b"\0",
                                   stderr=b"")
        if args[:2] == ["superloop-lint", "check"]:
            if self.change:
                self.change(root)
            return SimpleNamespace(returncode=self.check_status,
                                   stdout=self.report, stderr=b"")
        if args[:2] == ["superloop-lint", "export"]:
            if not self.export_status:
                Path(args[args.index("--out") + 1]).write_bytes(self.labels)
            return SimpleNamespace(returncode=self.export_status, stdout=b"", stderr=b"")
        raise AssertionError(args)


class UnsafeCheckCases(unittest.TestCase):
    def case(self, *, source=SOURCE, cargo=CARGO, inventory=INVENTORY,
             labels=LABELS, report=REPORT, extra=None, environment=None,
             check_status=0, export_status=0, git_status=0, change=None,
             setup=None):
        with tempfile.TemporaryDirectory(prefix="unsafe-check-fixture-") as temporary:
            root = Path(temporary)
            files = {"Cargo.toml": cargo, "src/lib.rs": source}
            if inventory is not ABSENT:
                files["ci/unsafe-sites.toml"] = inventory
            files.update(extra or {})
            for name, contents in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(contents)
            if setup:
                setup(root)
            runner = FakeRunner(labels, report, check_status, export_status,
                                git_status, change)
            env = {"CARGO_HOME": str(root / "cargo-home")}
            env.update(environment or {})
            return CHECKER.run_check(root, runner, env)

    def assert_code(self, code, status=1, **changes):
        result, actual = self.case(**changes)
        self.assertEqual(actual, status, result)
        self.assertIn(code, [finding["code"] for finding in result["findings"]], result)

    def assert_clean(self, **changes):
        result, actual = self.case(**changes)
        self.assertEqual(actual, 0, result)
        self.assertEqual(result["findings"], [], result)

    def test_base_positive(self):
        """´test:integration:test-base-positive´"""
        result, status = self.case()
        self.assertEqual(status, 0, result)
        self.assertEqual((result["files_scanned"], result["sites_seen"],
                          result["rows_seen"]), (1, 1, 1))
        self.assertEqual(result["findings"], [])
        raw_reason = SOURCE.replace(b'reason = "one reviewed private operation"',
                                    b'reason = r#"one reviewed private operation"#')
        result, status = self.case(source=raw_reason)
        self.assertEqual(status, 0, result)
        result, status = self.case(source=b'#[doc = "allow(unsafe_code)"]\n' + SOURCE)
        self.assertEqual(status, 0, result)
        result, status = self.case(source=SOURCE.replace(b"fn touch_one", b"const fn touch_one"))
        self.assertEqual(status, 0, result)

    def test_foreign_site(self):
        """´test:integration:test-foreign-site´"""
        self.assert_clean()
        for path in ("../outside.rs", "dependency/src/lib.rs"):
            with self.subTest(path=path):
                self.assert_code("ForeignSite", inventory=INVENTORY.replace(
                    b'src/lib.rs', path.encode()))

    def test_extra_site(self):
        """´test:integration:test-extra-site´"""
        self.assert_clean()
        self.assert_code("ExtraSite", inventory=ABSENT)
        self.assert_code("ExtraSite", source=SOURCE +
                         b"fn extra() { unsafe { touch(); } }\n")

    def test_missing_site(self):
        """´test:integration:test-missing-site´"""
        self.assert_clean()
        self.assert_code("MissingSite", source=b"fn touch_one() {}\n")

    def test_changed_site(self):
        """´test:integration:test-changed-site´"""
        self.assert_clean()
        for changed in (b"unsafe { touch(1); }", b"unsafe { touch();; }"):
            with self.subTest(changed=changed):
                self.assert_code("ChangedSite", source=SOURCE.replace(
                    b"unsafe { touch(); }", changed))

    def test_duplicate_row(self):
        """´test:integration:test-duplicate-row´"""
        self.assert_clean()
        self.assert_code("DuplicateRow", inventory=INVENTORY +
                         INVENTORY[INVENTORY.index(b"[[sites]]"):])
        self.assert_code("DuplicateRow", inventory=INVENTORY +
                         INVENTORY[INVENTORY.index(b"[[sites]]"):].replace(
                             b'touch_one', b'touch_two'))

    def test_duplicate_site(self):
        """´test:integration:test-duplicate-site´"""
        self.assert_clean()
        repeated = SOURCE.replace(b"}\n", "    // SAFETY: (´cav:fixture:site´) The symbolic pointer is valid for this fixture.\n    unsafe { touch(); }\n}\n".encode())
        self.assert_code("DuplicateSite", source=repeated)

    def test_safety_mismatch(self):
        """´test:integration:test-safety-mismatch´"""
        self.assert_clean()
        for changed in (SOURCE.replace(b"    // SAFETY:", b"    // omitted:"),
                        SOURCE.replace(b"    unsafe", b"    let x = 1;\n    unsafe"),
                        SOURCE.replace(b"cav:fixture:site", b"cav:fixture:other"),
                        SOURCE.replace(b"symbolic pointer", b"different pointer"),
                        SOURCE.replace(b"// SAFETY: (", b"// SAFETY:  (")):
            with self.subTest(changed=changed):
                self.assert_code("SafetyMismatch", source=changed)

    def test_exception_mismatch(self):
        """´test:integration:test-exception-mismatch´"""
        self.assert_clean()
        for attribute in (b"", b"#[expect(unsafe_code)]\n",
                          b'#[expect(unsafe_code, reason = "")]\n'):
            with self.subTest(attribute=attribute):
                self.assert_code("ExceptionMismatch", source=SOURCE.replace(
                    SOURCE.splitlines(keepends=True)[0], attribute))

    def test_broad_exception(self):
        """´test:integration:test-broad-exception´"""
        self.assert_clean()
        for prefix in (b"#![allow(unsafe_code)]\n",
                       b"#! [allow(unsafe_code)]\n",
                       b"#![allow(rust_2024_compatibility)]\n",
                       b"#[allow(unsafe_code)]\nmod outer {}\n",
                       b"#![allow(unsafe_op_in_unsafe_fn)]\n",
                       b"#![allow(dead_code, unsafe_code)]\n"):
            with self.subTest(prefix=prefix):
                self.assert_code("BroadException", source=prefix + SOURCE)
        self.assert_code("BroadException", environment={"RUSTFLAGS": "--cap-lints warn"})
        self.assert_code("BroadException", environment={"RUSTFLAGS": "--allow=unsafe_code"})
        for environment in ({"RUSTFLAGS": "-A unsafe-code"},
                            {"RUSTFLAGS": "-A rust-2024-compatibility"},
                            {"CARGO_BUILD_RUSTFLAGS": "--allow=unsafe_code"},
                            {"CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS": "-Aunsafe_code"}):
            with self.subTest(environment=environment):
                self.assert_code("BroadException", environment=environment)
        self.assert_code("BroadException", source=SOURCE.replace(
            b'#[expect(unsafe_code, reason = "one reviewed private operation")]',
            b"#[allow(unsafe_code)]"))
        self.assert_code("BroadException", extra={".cargo/config.toml":
                         b'[build]\nrustflags = ["--force-warn=unsafe_code"]\n'})
        self.assert_code("BroadException", source=SOURCE +
                         b'#[expect(unsafe_code, reason = "crate")]\nextern crate alloc;\n')

    def test_lint_inheritance(self):
        """´test:integration:test-lint-inheritance´"""
        self.assert_clean()
        self.assert_code("LintInheritance", cargo=CARGO.replace(
            b"workspace = true", b"workspace = false"))
        for name in (b"unsafe_code", b"unsafe_op_in_unsafe_fn",
                     b"unfulfilled_lint_expectations"):
            with self.subTest(name=name):
                self.assert_code("LintInheritance", cargo=CARGO.replace(
                    name + b' = "deny"', name + b' = "warn"'))

    def test_stale_expectation(self):
        """´test:integration:test-stale-expectation´"""
        self.assert_clean()
        self.assert_code("StaleExpectation", source=SOURCE.replace(
            "    // SAFETY: (´cav:fixture:site´) The symbolic pointer is valid for this fixture.\n    unsafe { touch(); }\n".encode(), b""), inventory=ABSENT)

    def test_unsupported_lint(self):
        """´test:integration:test-unsupported-lint´"""
        self.assert_clean()
        self.assert_code("UnsupportedLint", source=SOURCE.replace(
            b"#[expect(unsafe_code, reason = \"one reviewed private operation\")]",
            b"#[cfg_attr(test, expect(unsafe_code, reason = \"one reviewed private operation\"))]"))
        self.assert_code("UnsupportedLint", source=b"#![allow(warnings)]\n" + SOURCE)
        self.assert_code("UnsupportedLint", environment={"RUSTC_WRAPPER": "unknown-wrapper"})

    def test_inventory_shape(self):
        """´test:integration:test-inventory-shape´"""
        self.assert_clean()
        variants = (INVENTORY.replace(b"version = 1", b"version = 2"),
                    INVENTORY.replace(b'item = "touch_one"\n', b""),
                    INVENTORY + b'unknown = "x"\n',
                    INVENTORY.replace(b'path = "src/lib.rs"', b'path = 1'),
                    INVENTORY.replace(b'version = 1', b'version = 1\nversion = 1'))
        for value in variants:
            with self.subTest(value=value):
                self.assert_code("InventoryShape", inventory=value)

    def test_label_mismatch(self):
        """´test:integration:test-label-mismatch´"""
        self.assert_clean()
        for value in (LABELS.replace(b"dec:fixture:admission", b"dec:fixture:missing"),
                      LABELS.replace(b"cav:fixture:site", b"cav:foreign:site"),
                      LABELS.replace(b'kind = "cav"', b'kind = "dec"')):
            with self.subTest(value=value):
                self.assert_code("LabelMismatch", labels=value)
        self.assert_code("LabelMismatch", inventory=INVENTORY.replace(
            b"cav:fixture:site", b"cav:fixture:other"))

    def test_label_evidence_unavailable(self):
        """´test:integration:test-label-evidence-unavailable´"""
        self.assert_clean()
        self.assert_code("LabelEvidenceUnavailable", status=2, check_status=1)
        self.assert_code("LabelEvidenceUnavailable", status=2,
                         report=REPORT.replace(b'"deferred":0', b'"deferred":1'))
        self.assert_code("LabelEvidenceUnavailable", status=2, report=b"not-json")
        self.assert_code("LabelEvidenceUnavailable", status=2, export_status=1)

    def test_source_escape(self):
        """´test:integration:test-source-escape´"""
        self.assert_clean()
        self.assert_code("SourceEscape", source=b'include!("../../outside.rs");\n',
                         inventory=ABSENT)
        self.assert_code("SourceEscape", source=b'include!("../target/generated.rs");\n',
                         inventory=ABSENT)
        self.assert_code("SourceEscape", source=b'', inventory=ABSENT,
                         cargo=CARGO + b'\n[lib]\npath = "../outside.rs"\n')
        self.assert_code("SourceEscape", source=b'', inventory=ABSENT,
                         cargo=CARGO + b'\n[[bin]]\nname = "outside"\npath = "../outside.rs"\n')
        self.assert_code("SourceEscape", environment={"CARGO_TARGET_DIR": "src"})
        def link(root):
            (root / "src" / "linked.rs").symlink_to(root / "src" / "lib.rs")
        self.assert_code("SourceEscape", inventory=ABSENT, setup=link)
        def link_inventory(root):
            (root / "ci").mkdir(exist_ok=True)
            (root / "ci" / "real-sites.toml").write_bytes(INVENTORY)
            (root / "ci" / "unsafe-sites.toml").symlink_to(root / "ci" / "real-sites.toml")
        self.assert_code("SourceEscape", inventory=ABSENT, setup=link_inventory)

    def test_unclassified_source(self):
        """´test:integration:test-unclassified-source´"""
        self.assert_clean()
        self.assert_code("UnclassifiedSource", source=b'include!(concat!("a", ".rs"));\n',
                         inventory=ABSENT)
        self.assert_code("UnclassifiedSource", source=b'#[path = concat!("a", ".rs")] mod generated;\n',
                         inventory=ABSENT)
        self.assert_code("UnclassifiedSource", source=b'macro_rules! make_mod { () => { mod generated; } }\n',
                         inventory=ABSENT)
        self.assert_code("UnclassifiedSource", source=b'mod inner { #[path = "x.rs"] mod thing; }\n',
                         inventory=ABSENT)

    def test_source_syntax(self):
        """´test:integration:test-source-syntax´"""
        self.assert_clean()
        for source in (b'r###"unfinished', b'/* unfinished', b'fn f() {',
                       b"fn f() { let x = '; }", "fn café() {}".encode()):
            with self.subTest(source=source):
                self.assert_code("SourceSyntax", source=source, inventory=ABSENT)

    def test_unsupported_form(self):
        """´test:integration:test-unsupported-form´"""
        self.assert_clean()
        forms = (b"unsafe fn f() {}", b"unsafe impl Send for X {}",
                 b"unsafe trait T {}", b'unsafe extern "C" { fn f(); }',
                 b'extern "C" { unsafe fn f(); unsafe static X: i32; }',
                 b"type F = unsafe fn();", b"#[unsafe(no_mangle)] fn f() {}",
                 b"macro_rules! m { () => { unsafe { f(); } }; }",
                 b"fn f() { m!(unsafe { f(); }); }",
                 b"fn g() { macro_rules! m ( () => { unsafe { f(); } } ); }",
                 b"fn g() { macro_rules! m [ () => { unsafe { f(); } } ]; }")
        for source in forms:
            with self.subTest(source=source):
                self.assert_code("UnsupportedForm", source=source, inventory=ABSENT)

    def test_unsupported_owner(self):
        """´test:integration:test-unsupported-owner´"""
        self.assert_clean()
        forms = (SOURCE.replace(b"fn touch_one", b"pub fn touch_one"),
                 b"impl<T> <T as Trait>::Assoc { fn f() { unsafe { g(); } } }",
                 b"impl Trait for X { fn f() { unsafe { g(); } } }",
                 b"fn outer() { fn inner() { unsafe { g(); } } }",
                 b"impl X { fn f() {} }\nimpl X { fn f() { unsafe { g(); } } }")
        for source in forms:
            with self.subTest(source=source):
                self.assert_code("UnsupportedOwner", source=source, inventory=ABSENT)
        self.assert_code("UnsupportedOwner", source=b'fn outer() { mod inner {\n' +
                         SOURCE + b'} }\n')
        self.assert_code("UnsupportedOwner", source=b'fn outer() { include!("inner.rs.txt"); }\n',
                         extra={"src/inner.rs.txt": SOURCE})
        self.assert_code("UnsupportedOwner", source=b'const _: () = {\n' + SOURCE + b'};\n')

    def test_public_unsafe(self):
        """´test:integration:test-public-unsafe´"""
        self.assert_clean()
        self.assert_code("PublicUnsafe", source=b"pub unsafe fn f() {}", inventory=ABSENT)
        self.assert_code("PublicUnsafe", source=b"pub const unsafe fn f() {}", inventory=ABSENT)
        self.assert_code("PublicUnsafe", source=b"pub unsafe fn f() {}",
                         inventory=INVENTORY.replace(b"version = 1", b"version = 2"))

    def test_test_site(self):
        """´test:integration:test-test-site´"""
        self.assert_clean()
        self.assert_code("TestSite", source=b"#[test]\n" + SOURCE, inventory=ABSENT)
        self.assert_code("TestSite", source=b"#[cfg(test)] mod tests {\n" + SOURCE + b"}\n",
                         inventory=ABSENT)
        self.assert_code("TestSite", source=b"#![cfg(test)]\nfn harmless() {}\n" + SOURCE,
                         inventory=ABSENT)
        self.assert_code("TestSite", source=b'#[cfg(all(test, any(feature = "a", feature = "b")))]\n' + SOURCE,
                         inventory=ABSENT)
        self.assert_code("TestSite", source=b"", inventory=ABSENT,
                         extra={"tests/site.rs": SOURCE})
        self.assert_code("TestSite", source=b'#[cfg(test)] mod tests;\n',
                         extra={"src/tests.rs": SOURCE})

    def test_input_changed(self):
        """´test:integration:test-input-changed´"""
        self.assert_clean()
        self.assert_code("InputChanged", status=2,
                         change=lambda root: (root / "src/lib.rs").write_bytes(SOURCE + b"\n"))
        self.assert_code("InputChanged", status=2,
                         change=lambda root: (root / "src/new.rs").write_bytes(b""))

    def test_input_unavailable(self):
        """´test:integration:test-input-unavailable´"""
        self.assert_clean()
        self.assert_code("InputUnavailable", status=2, source=b"\xff")
        self.assert_code("InputUnavailable", status=2, git_status=1)
        self.assert_code("InputUnavailable", status=2,
                         setup=lambda root: (root / "src/lib.rs").chmod(0))
        saved = CHECKER.tomllib
        try:
            CHECKER.tomllib = None
            self.assert_code("InputUnavailable", status=2)
        finally:
            CHECKER.tomllib = saved

    def test_usage(self):
        """´test:integration:test-usage´"""
        self.assert_clean()
        for args in ([], ["--unknown"]):
            with self.subTest(args=args):
                with redirect_stdout(io.StringIO()) as out:
                    status = CHECKER.main(args)
                self.assertEqual(status, 2)
                self.assertIn('"code": "Usage"', out.getvalue())
        with redirect_stdout(io.StringIO()):
            self.assertEqual(CHECKER.main(["--help"]), 0)

    def test_recognition_controls(self):
        """´test:integration:test-recognition-controls´"""
        prefix = (b'/* unsafe /* unsafe */ */\n// unsafe\n/// unsafe\n'
                  b'const S: &str = "unsafe \\" quote";\n'
                  b'const R: &str = r###"unsafe \"##"###;\n'
                  b'const B: &[u8] = b"unsafe"; const C: &CStr = c"unsafe";\n'
                  b"const X: char = '\\n'; fn life<'a>(v: &'a u8) {}\n"
                  b"'label: loop { break 'label; }\n"
                  b"fn raw<'r#unsafe>(v: &'r#unsafe u8) {}\n"
                  b'const ID: &str = stringify!(r#unsafe);\n'
                  b'macro_rules! m { () => { "unsafe" }; }\n'
                  b'const unsafeish: usize = 0;\n')
        result, status = self.case(source=prefix + SOURCE)
        self.assertEqual((status, result["sites_seen"]), (0, 1), result)
        result, status = self.case(source=b"\xef\xbb\xbf#!/usr/bin/env rust-script\n" + SOURCE)
        self.assertEqual((status, result["sites_seen"]), (0, 1), result)
        nested = SOURCE.replace(b"unsafe { touch(); }", b"unsafe { unsafe { touch(); } }")
        result, status = self.case(source=nested)
        self.assertEqual((status, result["sites_seen"]), (1, 2), result)
        statement = SOURCE.replace(b"    unsafe { touch(); }", b"    let p = unsafe { touch(); };")
        result, status = self.case(source=statement)
        self.assertEqual((status, result["sites_seen"]), (0, 1), result)
        two_in_statement = SOURCE.replace(b"    unsafe { touch(); }",
                                          b"    let p = (unsafe { touch(); }, unsafe { touch(); });")
        result, status = self.case(source=two_in_statement)
        self.assertEqual(status, 1, result)
        self.assertIn("SafetyMismatch", [finding["code"] for finding in result["findings"]])
        first, _ = self.case(source=two_in_statement)
        second, _ = self.case(source=two_in_statement)
        self.assertEqual(first, second)

    def test_include_data_and_literal_source(self):
        """´test:integration:test-include-data-and-literal-source´"""
        result, status = self.case(source=b'include_str!("extra.rs.txt"); include_bytes!("extra.rs.txt");',
                                   inventory=ABSENT, extra={"src/extra.rs.txt": SOURCE})
        self.assertEqual((status, result["sites_seen"]), (0, 0), result)
        result, status = self.case(source=b'include!("extra.rs.txt");',
                                   inventory=INVENTORY.replace(b'src/lib.rs', b'src/extra.rs.txt'),
                                   extra={"src/extra.rs.txt": SOURCE})
        self.assertEqual((status, result["sites_seen"]), (0, 1), result)
        result, status = self.case(source=b'include!(r#"extra.rs.txt"#);',
                                   inventory=INVENTORY.replace(b'src/lib.rs', b'src/extra.rs.txt'),
                                   extra={"src/extra.rs.txt": SOURCE})
        self.assertEqual((status, result["sites_seen"]), (0, 1), result)

    def test_target_ownership_cases(self):
        """´test:integration:test-target-ownership-cases´"""
        for path in ("build.rs", "examples/sample.rs"):
            with self.subTest(path=path):
                result, status = self.case(source=b"", extra={path: SOURCE},
                                           inventory=INVENTORY.replace(b"src/lib.rs", path.encode()))
                self.assertEqual((status, result["sites_seen"]), (0, 1), result)
        result, status = self.case(source=b"", extra={"custom/example.rs": SOURCE},
                                   cargo=CARGO + b'\n[[example]]\nname = "custom"\npath = "custom/example.rs"\n',
                                   inventory=INVENTORY.replace(b"src/lib.rs", b"custom/example.rs"))
        self.assertEqual((status, result["sites_seen"]), (0, 1), result)
        self.assert_code("UnsupportedOwner", source=b"", inventory=ABSENT,
                         extra={"benches/sample.rs": SOURCE})
        self.assert_code("UnsupportedOwner", source=b'#[cfg(any(test, feature = "x"))]\n' + SOURCE,
                         inventory=ABSENT)
        generic = SOURCE.replace(b"fn touch_one()", b"impl<T> X<T> {\n#[expect(unsafe_code, reason = \"one reviewed private operation\")]\nfn touch_one()")
        generic = generic.replace(SOURCE.splitlines(keepends=True)[0], b"", 1)
        generic = generic + b"}\n"
        result, status = self.case(source=generic,
                                   inventory=INVENTORY.replace(b'item = "touch_one"',
                                                               b'item = "X::touch_one"'))
        self.assertEqual((status, result["sites_seen"]), (0, 1), result)

    def test_distinct_modules_and_rows(self):
        """´test:integration:test-distinct-modules-and-rows´"""
        second = SOURCE.replace(b"cav:fixture:site", b"cav:fixture:second")
        first_row = INVENTORY.replace(b"src/lib.rs", b"src/one.rs").replace(
            b'item = "touch_one"', b'item = "one::touch_one"')
        second_row = INVENTORY[INVENTORY.index(b"[[sites]]"):].replace(
            b"src/lib.rs", b"src/two.rs").replace(
                b'item = "touch_one"', b'item = "two::touch_one"').replace(
                    b"cav:fixture:site", b"cav:fixture:second")
        labels = LABELS.replace(b"\n]\n", b'\n  { label = "cav:fixture:second", kind = "cav", file = "docs/fixture.md" },\n]\n')
        result, status = self.case(source=b"mod one; mod two;", extra={
            "src/one.rs": SOURCE, "src/two.rs": second},
            inventory=first_row + second_row, labels=labels)
        self.assertEqual((status, result["sites_seen"], result["rows_seen"]),
                         (0, 2, 2), result)
        result, status = self.case(source=b'mod extra;',
                                   inventory=INVENTORY.replace(b'src/lib.rs', b'src/extra.rs').replace(
                                       b'item = "touch_one"', b'item = "extra::touch_one"'),
                                   extra={"src/extra.rs": SOURCE})
        self.assertEqual((status, result["sites_seen"]), (0, 1), result)
        result, status = self.case(source=b'#[path = "extra.rs.txt"] mod renamed;',
                                   inventory=INVENTORY.replace(b'src/lib.rs', b'src/extra.rs.txt').replace(
                                       b'item = "touch_one"', b'item = "renamed::touch_one"'),
                                   extra={"src/extra.rs.txt": SOURCE})
        self.assertEqual((status, result["sites_seen"]), (0, 1), result)
        result, status = self.case(source=b'#[path = r#"extra.rs.txt"#] mod renamed;',
                                   inventory=INVENTORY.replace(b'src/lib.rs', b'src/extra.rs.txt').replace(
                                       b'item = "touch_one"', b'item = "renamed::touch_one"'),
                                   extra={"src/extra.rs.txt": SOURCE})
        self.assertEqual((status, result["sites_seen"]), (0, 1), result)


class ExternCheckCases(unittest.TestCase):
    def extern_case(self, *, declaration=EXTERN_SOURCE, inventory=EXTERN_INVENTORY,
                    library=b"mod execution;\n", manifest=EXTERN_MEMBER,
                    root_manifest=EXTERN_CARGO, labels=EXTERN_LABELS, extra=None,
                    **options):
        files = {"packages/wallet-custody/Cargo.toml": manifest,
                 "packages/wallet-custody/src/lib.rs": library,
                 "packages/wallet-custody/src/execution.rs": declaration}
        files.update(extra or {})
        options.setdefault("report", EXTERN_REPORT)
        return UnsafeCheckCases.case(self, source=b"", cargo=root_manifest,
                                     inventory=inventory, labels=labels, extra=files,
                                     **options)

    def extern_code(self, code, **changes):
        result, status = self.extern_case(**changes)
        self.assertEqual(status, 1, result)
        self.assertIn(code, [finding["code"] for finding in result["findings"]], result)

    def test_extern_positive(self):
        """´test:integration:test-extern-positive´"""
        result, status = self.extern_case()
        self.assertEqual(status, 0, result)
        self.assertEqual((result["sites_seen"], result["rows_seen"]), (1, 1))

    def test_extern_unsupported_forms(self):
        """´test:integration:test-extern-unsupported-forms´"""
        changes = [
            (b'extern "C"', b'extern "system"'),
            (b'extern "C"', b'extern'),
            (b'extern "C"', b'extern "\\x43"'),
            (b'extern "C"', b'extern r"C"'),
            (b'static nonce_function_rfc6979', b'static mut nonce_function_rfc6979'),
            (b'fn sign', b'safe fn sign'),
            (b'static nonce_function_rfc6979', b'safe static nonce_function_rfc6979'),
            (b'fn sign', b'unsafe fn sign'),
            (b'static nonce_function_rfc6979', b'unsafe static nonce_function_rfc6979'),
            (b"fn sign<'a, 'b>", b"fn sign<'a, T>"),
            (b"fn sign<'a, 'b>", b"fn sign<'a, const N: usize>"),
            (b"fn sign<'a, 'b>", b"fn sign<>"),
            (b') -> i32;', b') -> i32 where Context: Sized;'),
            (b') -> i32;', b') -> i32 { 0 }'),
            (b') -> i32;', b', ...) -> i32;'),
            (b'    static nonce_function_rfc6979: NonceFn;',
             b'    type nonce_function_rfc6979 = NonceFn;'),
            (b'#[link_name = "rustsecp256k1_v0_14_sign"]', b'#[link_name = concat!("a", "b")]'),
            (b'#[link_name = "rustsecp256k1_v0_14_sign"]', b''),
            (b'#[link_name = "rustsecp256k1_v0_14_sign"]',
             b'#[link_name = "rustsecp256k1_v0_14_sign"]\n'
             b'    #[link_name = "second_symbol"]'),
            (b'    fn sign<', b'    fn nonce_function_rfc6979<'),
            (b'"rustsecp256k1_v0_14_sign"',
             b'"rustsecp256k1_v0_14_nonce_function_rfc6979"'),
            (b'unsafe extern "C" {', b'unsafe extern "C" {\n    #![doc = "inner"]'),
            (b'unsafe extern "C" {', b'unsafe extern "C" {\n    #[doc = "outer"]'),
            (b'#[expect(unsafe_code, reason = "reviewed foreign declarations")]',
             b'#[expect(unused)]'),
            (b'#[expect(unsafe_code, reason = "reviewed foreign declarations")]',
             b'#[allow(unused)]'),
        ]
        for old, new in changes:
            with self.subTest(old=old, new=new):
                self.extern_code("UnsupportedForm", declaration=EXTERN_SOURCE.replace(old, new, 1))
        self.extern_code("UnsupportedForm", declaration=EXTERN_SOURCE.replace(
            EXTERN_SOURCE[EXTERN_SOURCE.index(b'    #[link_name'):EXTERN_SOURCE.index(b'\n}')], b''))
        self.extern_code("UnsupportedForm", declaration=EXTERN_SOURCE.replace(
            EXTERN_SOURCE[EXTERN_SOURCE.index(b'unsafe extern "C" {'):], b'unsafe extern "C";\n'))
        self.extern_code("UnsupportedForm", declaration=EXTERN_SOURCE.replace(
            b'#[expect(unsafe_code, reason = "reviewed foreign declarations")]',
            b'#[unsafe(no_mangle)]\n#[expect(unsafe_code, reason = "reviewed foreign declarations")]'))
        self.extern_code("UnsupportedForm", declaration=b'/// Foreign declarations.\n' +
                         EXTERN_SOURCE)
        old = b')]\nunsafe extern'
        new = b')]\n/// Foreign declarations.\nunsafe extern'
        self.extern_code("UnsupportedForm", declaration=EXTERN_SOURCE.replace(old, new),
                         inventory=EXTERN_INVENTORY.replace(old, new))
        old = b'unsafe extern "C" {\n'
        new = b'unsafe extern "C" {\n    //! Foreign declarations.\n'
        self.extern_code("UnsupportedForm", declaration=EXTERN_SOURCE.replace(old, new),
                         inventory=EXTERN_INVENTORY.replace(old, new))

    def test_extern_owner_and_conditional(self):
        """´test:integration:test-extern-owner-and-conditional´"""
        self.extern_code("UnsupportedOwner", manifest=EXTERN_MEMBER.replace(
            b'wallet-custody', b'other-package'))
        self.extern_code("UnsupportedOwner", library=b'pub mod execution;\n')
        nested = b'mod inner {\n' + EXTERN_SOURCE + b'\n}\n'
        row = EXTERN_INVENTORY.replace(b'module = "execution"',
                                       b'module = "execution::inner"')
        result, status = self.extern_case(declaration=nested, inventory=row)
        self.assertEqual(status, 0, result)
        self.extern_code("UnsupportedOwner", declaration=b'pub mod inner {\n' +
                         EXTERN_SOURCE + b'\n}\n', inventory=row)
        self.extern_code("UnsupportedOwner", declaration=EXTERN_SOURCE.replace(
            b'unsafe extern', b'pub unsafe extern'))
        self.extern_code("UnsupportedOwner", declaration=EXTERN_SOURCE.replace(
            b'fn sign', b'pub fn sign'))
        self.extern_code("UnsupportedOwner", declaration=EXTERN_SOURCE.replace(
            b'#[link_name = "rustsecp256k1_v0_14_sign"]', b'#[cfg(feature = "x")]'))
        self.extern_code("UnsupportedOwner", library=b'mod execution {\n    pub mod inner;\n}\n',
                         extra={"packages/wallet-custody/src/inner.rs": EXTERN_SOURCE})
        for attr in (b'#[cfg(false)]\n', b'#[cfg(feature = "x")]\n',
                     b'#[cfg(all())]\n', b'#[cfg_attr(test, doc = "x")]\n'):
            with self.subTest(attr=attr):
                self.extern_code("UnsupportedOwner", declaration=attr + EXTERN_SOURCE)
                self.extern_code("UnsupportedOwner", library=attr + b'mod execution;\n')
        self.extern_code("TestSite", library=b'#[cfg(test)] mod execution;\n')
        self.extern_code("TestSite", library=b'#[test] mod execution;\n')
        self.extern_code("TestSite", declaration=b'#[test] fn case() {\n' + EXTERN_SOURCE + b'\n}')
        self.extern_code("TestSite", manifest=EXTERN_MEMBER +
                         b'\n[[test]]\nname = "foreign"\npath = "src/execution.rs"\n',
                         library=b'')
        self.extern_code("UnsupportedOwner", declaration=b'const _: () = {\n' +
                         EXTERN_SOURCE + b'};\n')
        inner_row = EXTERN_INVENTORY.replace(b'module = "execution"',
                                             b'module = "execution::inner"')
        for attr in (b'#[cfg(false)]\n', b'#[cfg(feature = "x")]\n',
                     b'#[cfg(all())]\n', b'#[cfg_attr(test, doc = "x")]\n'):
            with self.subTest(inner_attr=attr):
                inner = b'#!' + attr[1:]
                self.extern_code("UnsupportedOwner", declaration=inner + EXTERN_SOURCE)
                self.extern_code("UnsupportedOwner", declaration=b'mod inner {\n' +
                                 inner + EXTERN_SOURCE + b'}\n', inventory=inner_row)

    def test_extern_inventory_and_correspondence(self):
        """´test:integration:test-extern-inventory-and-correspondence´"""
        for old, new in (
            (b'form = "extern-block"', b'form = "block"'),
            (b'crate = "wallet-custody"\n', b''),
            (b'\nreason = "reviewed foreign declarations"', b'\nreason = ""'),
            (b'abi = "C"', b'abi = 7'),
            (b'abi = "C"', b'abi = "C"\nextra = "x"'),
            (b'kind = "fn"', b'kind = "other"'),
            (b'kind = "fn", ', b''),
            (b'name = "sign"', b'name = "nonce_function_rfc6979"'),
            (b'link_name = "rustsecp256k1_v0_14_sign"',
             b'link_name = "rustsecp256k1_v0_14_nonce_function_rfc6979"'),
            (b'members = [\n', b'members = []\n# '),
        ):
            with self.subTest(old=old, new=new):
                self.extern_code("InventoryShape", inventory=EXTERN_INVENTORY.replace(old, new, 1))
        self.extern_code("ForeignSite", inventory=EXTERN_INVENTORY.replace(
            b'path = "packages/wallet-custody/src/execution.rs"', b'path = "../outside.rs"'))
        self.extern_code("ExtraSite", inventory=ABSENT)
        self.extern_code("MissingSite", declaration=b'')
        for old, new in (
            (b'crate = "wallet-custody"', b'crate = "other-package"'),
            (b'module = "execution"', b'module = "other"'),
            (b'abi = "C"', b'abi = "system"'),
            (b'kind = "fn"', b'kind = "static"'),
            (b'name = "sign"', b'name = "sign_other"'),
            (b'link_name = "rustsecp256k1_v0_14_sign"', b'link_name = "another_symbol"'),
            (b'  { kind = "fn", name = "sign", link_name = "rustsecp256k1_v0_14_sign" },\n'
             b'  { kind = "static", name = "nonce_function_rfc6979", link_name = "rustsecp256k1_v0_14_nonce_function_rfc6979" },',
             b'  { kind = "static", name = "nonce_function_rfc6979", link_name = "rustsecp256k1_v0_14_nonce_function_rfc6979" },\n'
             b'  { kind = "fn", name = "sign", link_name = "rustsecp256k1_v0_14_sign" },'),
        ):
            with self.subTest(old=old, new=new):
                self.extern_code("ChangedSite", inventory=EXTERN_INVENTORY.replace(old, new, 1))
        for old, new in (
            (b'*const Context', b'*mut Context'),
            (b'-> i32', b'-> u32'),
            (b"'a, 'b", b"'a, 'c"),
            (b'unsafe extern "C" {', b'unsafe  extern "C" {'),
            (b'fn sign', b'fn /* comment */ sign'),
            (b'#[expect(unsafe_code, reason = "reviewed foreign declarations")]',
             b'#[expect(unsafe_code,  reason = "reviewed foreign declarations")]'),
        ):
            with self.subTest(old=old, new=new):
                self.extern_code("ChangedSite", declaration=EXTERN_SOURCE.replace(old, new, 1))

    def test_extern_safety_and_exception(self):
        """´test:integration:test-extern-safety-and-exception´"""
        for old, new in (
            (b'// SAFETY:', b'// OTHER:'),
            (b'cav:fixture:extern', b'cav:fixture:other'),
            (b'individually reviewed.', b'changed.'),
        ):
            with self.subTest(old=old, new=new):
                self.extern_code("SafetyMismatch", declaration=EXTERN_SOURCE.replace(old, new, 1))
        self.extern_code("UnsupportedForm", declaration=EXTERN_SOURCE.replace(
            b'// SAFETY:', b'/// SAFETY:', 1))
        self.extern_code("SafetyMismatch", declaration=EXTERN_SOURCE.replace(
            b'#[expect', b'fn intervening() {}\n#[expect', 1))
        self.extern_code("SafetyMismatch", declaration=EXTERN_SOURCE + b'\n' +
                         EXTERN_SOURCE[EXTERN_SOURCE.index(b'#[expect'):])
        for old, new in (
            (b'#[expect(unsafe_code, reason = "reviewed foreign declarations")]\n', b''),
            (b'reason = "reviewed foreign declarations"', b'reason = ""'),
            (b'reason = "reviewed foreign declarations"',
             b'reason = r"reviewed foreign declarations"'),
        ):
            with self.subTest(old=old, new=new):
                self.extern_code("ExceptionMismatch", declaration=EXTERN_SOURCE.replace(old, new, 1))
        self.extern_code("ExceptionMismatch", inventory=EXTERN_INVENTORY.replace(
            b'reason = "reviewed foreign declarations"', b'reason = "other"'))
        self.extern_code("ExceptionMismatch", declaration=EXTERN_SOURCE.replace(
            b'#[expect(unsafe_code, reason = "reviewed foreign declarations")]',
            b'#[expect(unsafe_code, reason = "reviewed foreign declarations")]\n'
            b'#[expect(unsafe_code, reason = "reviewed foreign declarations")]'))
        self.extern_code("BroadException", declaration=EXTERN_SOURCE.replace(
            b'#[expect(unsafe_code, reason = "reviewed foreign declarations")]',
            b'#[allow(unsafe_code)]'))
        self.extern_code("UnsupportedLint", declaration=EXTERN_SOURCE.replace(
            b'#[expect(unsafe_code, reason = "reviewed foreign declarations")]',
            b'#[cfg_attr(test, expect(unsafe_code, reason = "reviewed foreign declarations"))]'))
        self.extern_code("StaleExpectation", declaration=EXTERN_SOURCE.replace(
            b'unsafe extern', b'extern'), inventory=ABSENT)

    def test_extern_duplicate_and_labels(self):
        """´test:integration:test-extern-duplicate-and-labels´"""
        self.extern_code("DuplicateRow", inventory=EXTERN_INVENTORY +
                         EXTERN_INVENTORY[EXTERN_INVENTORY.index(b'[[sites]]'):])
        self.extern_code("LabelMismatch", labels=EXTERN_LABELS.replace(
            b'kind = "cav"', b'kind = "fact"'))
        self.extern_code("LabelMismatch", labels=EXTERN_LABELS.replace(
            b'kind = "dec"', b'kind = "fact"'))
        self.extern_code("LabelMismatch", labels=EXTERN_LABELS.replace(
            b'  { label = "dec:fixture:extern-admission", kind = "dec", file = "docs/fixture.md" },\n',
            b''))
        self.extern_code("LabelMismatch", inventory=EXTERN_INVENTORY.replace(
            b'label = "cav:fixture:extern"', b'label = "cav:foreign:site"'))
        self.extern_code("SourceSyntax", declaration=EXTERN_SOURCE[:-2])
        self.extern_code("SourceSyntax", declaration=EXTERN_SOURCE + b'"unterminated')
        self.extern_code("SourceSyntax", declaration=EXTERN_SOURCE.replace(
            b"fn sign<'a, 'b>(context:", b"fn sign<'a, 'b>([context:"))

    def test_extern_nested_and_lexical(self):
        """´test:integration:test-extern-nested-and-lexical´"""
        for added in (b' unsafe { touch(); }', b' unsafe fn callback() {}',
                      b' type Callback = unsafe fn();', b' macro_rules! m { () => { unsafe {} } }'):
            with self.subTest(added=added):
                result, status = self.extern_case(declaration=EXTERN_SOURCE.replace(
                    b'    static nonce_function_rfc6979: NonceFn;',
                    b'    static nonce_function_rfc6979: NonceFn;' + added))
                self.assertEqual(status, 1, result)
                self.assertGreaterEqual(result["sites_seen"], 2, result)
                self.assertIn("UnsupportedForm", [item["code"] for item in result["findings"]])
        for payload in (b'// unsafe { ; }\n', b'/* nested /* unsafe */ ; } */\n'):
            with self.subTest(payload=payload):
                anchor = b'    #[link_name = "rustsecp256k1_v0_14_sign"]'
                result, status = self.extern_case(
                    declaration=EXTERN_SOURCE.replace(anchor, payload + anchor),
                    inventory=EXTERN_INVENTORY.replace(anchor, payload + anchor))
                self.assertEqual((status, result["sites_seen"], result["findings"]),
                                 (0, 1, []))
        self.extern_code("UnsupportedForm", declaration=EXTERN_SOURCE.replace(
            b'#[link_name = "rustsecp256k1_v0_14_sign"]',
            b'#[unsafe(link_name = "rustsecp256k1_v0_14_sign")]'))

    def test_extern_mixed_and_duplicates(self):
        """´test:integration:test-extern-mixed-and-duplicates´"""
        block_source = SOURCE.replace(b'cav:fixture:site', b'cav:fixture:block').replace(
            b'fn touch_one', b'fn touch_block')
        block_row = INVENTORY[INVENTORY.index(b'[[sites]]'):].replace(
            b'cav:fixture:site', b'cav:fixture:block').replace(b'touch_one', b'touch_block')
        mixed = EXTERN_INVENTORY + b'\n' + block_row.replace(b'path = "src/lib.rs"',
            b'path = "packages/wallet-custody/src/lib.rs"')
        labels = EXTERN_LABELS.replace(b'  { label = "dec:fixture:extern-admission", kind = "dec", file = "docs/fixture.md" },\n]\n',
            b'  { label = "dec:fixture:extern-admission", kind = "dec", file = "docs/fixture.md" },\n' +
            b'  { label = "cav:fixture:block", kind = "cav", file = "docs/fixture.md" },\n' +
            b'  { label = "dec:fixture:admission", kind = "dec", file = "docs/fixture.md" },\n]\n')
        result, status = self.extern_case(inventory=mixed,
                                         library=b'mod execution;\n' + block_source,
                                         labels=labels)
        self.assertEqual(status, 0, result)
        self.assertEqual((result["sites_seen"], result["rows_seen"]), (2, 2))
        self.extern_code("DuplicateRow", inventory=mixed.replace(
            b'cav:fixture:block', b'cav:fixture:extern'))
        self.extern_code("DuplicateSite", declaration=EXTERN_SOURCE + b'\n' + EXTERN_SOURCE)
        ordinary_row = INVENTORY[INVENTORY.index(b'[[sites]]'):].replace(
            b'path = "src/lib.rs"', b'path = "packages/wallet-custody/src/execution.rs"')
        self.extern_code("ExtraSite", inventory=b'version = 1\n' + ordinary_row)
        self.extern_code("MissingSite", inventory=b'version = 1\n' + ordinary_row)

    def test_extern_input_change(self):
        """´test:integration:test-extern-input-change´"""
        def mutate(root):
            path = root / "packages/wallet-custody/src/execution.rs"
            path.write_bytes(path.read_bytes() + b"\n")
        result, status = self.extern_case(change=mutate)
        self.assertEqual(status, 2, result)
        self.assertIn("InputChanged", [item["code"] for item in result["findings"]])

    def test_extern_member_roster_changes(self):
        """´test:integration:test-extern-member-roster-changes´"""
        function = (b'    #[link_name = "rustsecp256k1_v0_14_sign"]\n'
                    b"    fn sign<'a, 'b>(context: *const Context, input: &'a mut Output<'b>) -> i32;\n")
        static = (b'    #[link_name = "rustsecp256k1_v0_14_nonce_function_rfc6979"]\n'
                  b'    static nonce_function_rfc6979: NonceFn;\n')
        for change in (EXTERN_SOURCE.replace(function + static, static + function),
                       EXTERN_SOURCE.replace(function, b''),
                       EXTERN_SOURCE.replace(static, b''),
                       EXTERN_SOURCE.replace(b'fn sign', b'fn other'),
                       EXTERN_SOURCE.replace(b'static nonce_function_rfc6979',
                                             b'fn nonce_function_rfc6979() -> NonceFn'),
                       EXTERN_SOURCE.replace(b'"rustsecp256k1_v0_14_sign"', b'"other_symbol"')):
            with self.subTest(change=change):
                self.extern_code("ChangedSite", declaration=change)
        added = EXTERN_SOURCE.replace(b'    static nonce_function_rfc6979: NonceFn;\n',
            b'    static nonce_function_rfc6979: NonceFn;\n'
            b'    #[link_name = "another_symbol"]\n    fn other();\n')
        self.extern_code("ChangedSite", declaration=added)

    def test_extern_placement_and_lints(self):
        """´test:integration:test-extern-placement-and-lints´"""
        self.extern_code("UnsupportedOwner", library=b'fn inside() { mod execution; }\n')
        self.extern_code("UnsupportedOwner", library=b'#[path = "execution.rs"] mod other;\n')
        self.extern_code("UnsupportedOwner", library=b'mod execution;\n',
                         extra={"packages/wallet-custody/src/main.rs":
                                b'#[path = "execution.rs"] mod execution;\n'})
        self.extern_code("UnsupportedOwner", manifest=EXTERN_MEMBER +
                         b'\n[[bin]]\nname = "same-source"\npath = "src/lib.rs"\n')
        self.extern_code("TestSite", declaration=b'#[cfg(test)]\n' + EXTERN_SOURCE)
        self.extern_code("UnsupportedOwner", declaration=b'#[cfg_attr(test, doc = "x")]\n' + EXTERN_SOURCE)
        self.extern_code("UnsupportedOwner", declaration=EXTERN_SOURCE.replace(
            b'#[link_name = "rustsecp256k1_v0_14_sign"]',
            b'#[cfg(all())]\n    #[link_name = "rustsecp256k1_v0_14_sign"]'))
        for attr in (b'#[cfg(false)]', b'#[cfg(feature = "x")]',
                     b'#[cfg(all())]', b'#[cfg_attr(test, doc = "x")]'):
            with self.subTest(member_attr=attr):
                self.extern_code("UnsupportedOwner", declaration=EXTERN_SOURCE.replace(
                    b'#[link_name = "rustsecp256k1_v0_14_sign"]',
                    attr + b'\n    #[link_name = "rustsecp256k1_v0_14_sign"]'))
        self.extern_code("UnsupportedLint", declaration=EXTERN_SOURCE.replace(
            b'#[link_name = "rustsecp256k1_v0_14_sign"]',
            b'#[cfg_attr(test, expect(unsafe_code, reason = "x"))]\n'
            b'    #[link_name = "rustsecp256k1_v0_14_sign"]'))
        self.extern_code("UnsupportedLint", declaration=EXTERN_SOURCE.replace(
            b'context: *const Context',
            b'#[cfg_attr(test, expect(unsafe_code, reason = "x"))] context: *const Context'))
        self.extern_code("BroadException", library=b'#[expect(unsafe_code, reason = "x")]\nmod execution;\n')
        self.extern_code("BroadException", declaration=EXTERN_SOURCE.replace(
            b'#[link_name = "rustsecp256k1_v0_14_sign"]',
            b'#[expect(unsafe_code, reason = "x")]\n'
            b'    #[link_name = "rustsecp256k1_v0_14_sign"]'))
        self.extern_code("BroadException", declaration=EXTERN_SOURCE.replace(
            b'#[expect(unsafe_code, reason = "reviewed foreign declarations")]',
            b'#[warn(unsafe_code)]'))
        self.extern_code("LintInheritance", manifest=EXTERN_MEMBER.replace(
            b'[lints]\nworkspace = true', b''))

    def test_extern_row_order_and_source_literals(self):
        """´test:integration:test-extern-row-order-and-source-literals´"""
        result, status = self.extern_case()
        self.assertEqual(status, 0, result)
        repeated, repeated_status = self.extern_case()
        self.assertEqual((repeated, repeated_status), (result, status))
        for text in (b'// unsafe { ; }\n', b'/* nested /* unsafe */ ; } */\n'):
            with self.subTest(text=text):
                source = EXTERN_SOURCE.replace(
                    b'    #[link_name = "rustsecp256k1_v0_14_sign"]',
                    text + b'    #[link_name = "rustsecp256k1_v0_14_sign"]')
                self.extern_code("ChangedSite", declaration=source)
                parsed, _ = self.extern_case(declaration=source)
                self.assertEqual(parsed["sites_seen"], 1, parsed)
        self.extern_code("ExceptionMismatch", declaration=EXTERN_SOURCE.replace(
            b'#[expect(unsafe_code, reason = "reviewed foreign declarations")]',
            b'#[expect(unsafe_code, reason = "reviewed unsafe; { declaration }")]'))

    def test_extern_seven_ordinary_rows(self):
        """´test:integration:test-extern-seven-ordinary-rows´"""
        ordinary = []
        rows = []
        labels = []
        template = INVENTORY[INVENTORY.index(b"[[sites]]"):]
        for number in range(7):
            name = f"touch_{number}".encode()
            caveat = f"cav:fixture:block-{number}".encode()
            ordinary.append(SOURCE.replace(b"touch_one", name).replace(
                b"cav:fixture:site", caveat))
            rows.append(template.replace(b"touch_one", name).replace(
                b"cav:fixture:site", caveat).replace(
                b'src/lib.rs', b'packages/wallet-custody/src/lib.rs'))
            labels.append(b'  { label = "' + caveat +
                          b'", kind = "cav", file = "docs/fixture.md" },\n')
        head = EXTERN_LABELS[:EXTERN_LABELS.rfind(b"]\n")]
        export = (head + b''.join(labels) +
                  b'  { label = "dec:fixture:admission", kind = "dec", file = "docs/fixture.md" },\n]\n')
        for order in (rows + [EXTERN_INVENTORY[EXTERN_INVENTORY.index(b"[[sites]]"):]],
                      [EXTERN_INVENTORY[EXTERN_INVENTORY.index(b"[[sites]]"):]] + rows):
            with self.subTest(first=order[0][:24]):
                inventory = b"version = 1\n\n" + b"\n".join(order)
                result, status = self.extern_case(inventory=inventory, labels=export,
                    library=b"mod execution;\n" + b"\n".join(ordinary))
                self.assertEqual(status, 0, result)
                self.assertEqual((result["sites_seen"], result["rows_seen"]), (8, 8))

    def test_extern_two_distinct_caveats(self):
        """´test:integration:test-extern-two-distinct-caveats´"""
        second = EXTERN_SOURCE.replace(b"cav:fixture:extern", b"cav:fixture:extern-two")
        second = second.replace(b"sign", b"other").replace(
            b"nonce_function_rfc6979", b"other_nonce")
        row = EXTERN_INVENTORY[EXTERN_INVENTORY.index(b"[[sites]]"):].replace(
            b"cav:fixture:extern", b"cav:fixture:extern-two")
        row = row.replace(b"sign", b"other").replace(
            b"nonce_function_rfc6979", b"other_nonce")
        labels = (EXTERN_LABELS[:EXTERN_LABELS.rfind(b"]\n")] +
                  b'  { label = "cav:fixture:extern-two", kind = "cav", file = "docs/fixture.md" },\n]\n')
        result, status = self.extern_case(declaration=EXTERN_SOURCE + b"\n" + second,
            inventory=EXTERN_INVENTORY + b"\n" + row, labels=labels)
        self.assertEqual(status, 0, result)
        self.assertEqual((result["sites_seen"], result["rows_seen"]), (2, 2))

    def test_extern_changed_frozen_inputs(self):
        """´test:integration:test-extern-changed-frozen-inputs´"""
        for path in ("ci/unsafe-sites.toml", "docs/fixture.md"):
            with self.subTest(path=path):
                def mutate(root):
                    file = root / path
                    file.write_bytes(file.read_bytes() + b"changed\n")
                result, status = self.extern_case(change=mutate,
                                                  extra={"docs/fixture.md": b"before\n"})
                self.assertEqual(status, 2, result)
                self.assertIn("InputChanged", [item["code"] for item in result["findings"]])


if __name__ == "__main__":
    unittest.main()
