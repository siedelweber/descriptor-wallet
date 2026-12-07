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


if __name__ == "__main__":
    unittest.main()
