"""Tests for forkpreview.py. Standard library unittest only.

Run from the repo root:  python3 -m unittest discover -s tests -v
"""

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(TESTS_DIR)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import forkpreview  # noqa: E402

FIXTURES = os.path.join(REPO_ROOT, "fixtures")
SCRIPT = os.path.join(REPO_ROOT, "forkpreview.py")
EM_DASH = chr(0x2014)


def fixture(name):
    return os.path.join(FIXTURES, name)


def write_tree(root, files):
    """Write {relative/path: text-or-bytes} under root."""
    for rel, content in files.items():
        path = os.path.join(root, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if isinstance(content, bytes):
            with open(path, "wb") as fh:
                fh.write(content)
        else:
            with open(path, "w", encoding="utf-8", newline="") as fh:
                fh.write(content)


def pkg(**scripts):
    return json.dumps({"name": "t", "scripts": scripts})


class TreeTestCase(unittest.TestCase):
    """Base class with a temp-tree builder that cleans up after itself."""

    def make_tree(self, files):
        root = tempfile.mkdtemp(prefix="forkpreview-test-")
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        write_tree(root, files)
        return root

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = forkpreview.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    @staticmethod
    def rules(result):
        return [f["rule"] for f in result["findings"]]

    @staticmethod
    def finding(result, rule):
        for f in result["findings"]:
            if f["rule"] == rule:
                return f
        raise AssertionError("no finding %s in %r" % (rule, result["findings"]))


# 1. Chain resolution


class ChainResolutionTests(TreeTestCase):
    def chain(self, command, scripts, root=None):
        return forkpreview.resolve_command_chain(command, scripts, root)

    def test_npm_run_build_traces_into_script_body(self):
        # The original bug: the script body and its file step were not shown.
        scripts = {"build": "node scripts/build.js && next build"}
        self.assertEqual(
            self.chain("npm run build", scripts),
            ["npm run build",
             "build: node scripts/build.js && next build",
             "file: scripts/build.js"])

    def test_first_step_is_the_original_command(self):
        steps = self.chain("CI=1 npm run build", {"build": "echo b"})
        self.assertEqual(steps[0], "CI=1 npm run build")

    def test_run_word_variants_trace(self):
        scripts = {"build": "echo b"}
        for cmd in ("npm run build", "npm run-script build",
                    "pnpm run build", "yarn run build", "bun run build"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.chain(cmd, scripts),
                                 [cmd, "build: echo b"])

    def test_pnpm_and_yarn_shorthand_trace(self):
        scripts = {"lint": "echo l", "build": "echo b"}
        for cmd, name in (("pnpm lint", "lint"), ("yarn lint", "lint"),
                          ("pnpm build", "build"), ("yarn build", "build")):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.chain(cmd, scripts),
                                 [cmd, "%s: %s" % (name, scripts[name])])

    def test_bare_yarn_has_no_script(self):
        self.assertEqual(self.chain("yarn", {"build": "echo b"}), ["yarn"])

    def test_bun_shorthand_does_not_trace(self):
        scripts = {"build": "echo b", "test": "echo t", "install": "echo i"}
        for cmd in ("bun build", "bun test", "bun install"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.chain(cmd, scripts), [cmd])

    def test_ci_exec_and_npx_do_not_trace(self):
        scripts = {"ci": "echo ci", "exec": "echo x", "x": "echo x",
                   "dlx": "echo d", "audit": "echo a", "build": "echo b",
                   "vite": "echo v"}
        for cmd in ("npm ci", "npm exec build", "npx build", "npx vite",
                    "pnpm dlx build", "pnpm exec build", "yarn dlx build",
                    "npm audit"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.chain(cmd, scripts), [cmd])

    def test_npm_lifecycle_shorthand_traces(self):
        for name in ("build", "test", "start", "install", "prepare"):
            with self.subTest(name=name):
                cmd = "npm " + name
                self.assertEqual(self.chain(cmd, {name: "echo " + name}),
                                 [cmd, "%s: echo %s" % (name, name)])

    def test_npm_non_lifecycle_shorthand_does_not_trace(self):
        self.assertEqual(self.chain("npm lint", {"lint": "echo l"}),
                         ["npm lint"])

    def test_flags_with_values_are_skipped(self):
        scripts = {"build": "echo b"}
        for cmd in ("npm --prefix web run build",
                    "pnpm --filter app run build",
                    "npm --prefix=web run build",
                    "npm -w app run build",
                    "pnpm -F app build",
                    "yarn --cwd web build",
                    "npm --silent run build",
                    "npm run build --silent"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.chain(cmd, scripts),
                                 [cmd, "build: echo b"])

    def test_flag_value_is_not_mistaken_for_script_name(self):
        scripts = {"build": "echo b", "lint": "echo l"}
        self.assertEqual(self.chain("npm --prefix build run lint", scripts),
                         ["npm --prefix build run lint", "lint: echo l"])

    def test_args_after_double_dash(self):
        scripts = {"build": "echo b"}
        for cmd in ("npm run build -- --mode staging",
                    "pnpm run build -- --foo bar"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.chain(cmd, scripts),
                                 [cmd, "build: echo b"])

    def test_colon_script_names(self):
        scripts = {"build": "echo plain",
                   "build:prod": "vite build --mode production"}
        self.assertEqual(
            self.chain("npm run build:prod", scripts),
            ["npm run build:prod",
             "build:prod: vite build --mode production"])

    def test_env_assignment_prefix(self):
        scripts = {"build": "echo b"}
        for cmd in ("NODE_ENV=production npm run build",
                    "CI=1 FOO=bar pnpm build"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.chain(cmd, scripts),
                                 [cmd, "build: echo b"])

    def test_corepack_and_npx_wrappers_around_a_package_manager(self):
        scripts = {"build": "echo b"}
        for cmd in ("corepack pnpm run build", "npx pnpm run build"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.chain(cmd, scripts),
                                 [cmd, "build: echo b"])

    def test_pre_and_post_hooks_are_traced_in_order(self):
        scripts = {"prebuild": "node scripts/pre.js",
                   "build": "next build",
                   "postbuild": "node scripts/post.js"}
        self.assertEqual(
            self.chain("npm run build", scripts),
            ["npm run build",
             "prebuild: node scripts/pre.js", "file: scripts/pre.js",
             "build: next build",
             "postbuild: node scripts/post.js", "file: scripts/post.js"])

    def test_post_hook_alone(self):
        scripts = {"build": "next build", "postbuild": "node post.js"}
        self.assertEqual(
            self.chain("npm run build", scripts),
            ["npm run build", "build: next build",
             "postbuild: node post.js", "file: post.js"])

    def test_nested_npm_run_inside_a_script(self):
        scripts = {"build": "npm run compile && next build",
                   "compile": "tsc"}
        self.assertEqual(
            self.chain("npm run build", scripts),
            ["npm run build",
             "build: npm run compile && next build",
             "compile: tsc"])

    def test_interpreter_script_steps_without_root(self):
        cases = (("node scripts/a.js", "scripts/a.js"),
                 ("bash scripts/a.sh", "scripts/a.sh"),
                 ("sh scripts/a.sh", "scripts/a.sh"),
                 ("zsh scripts/a.sh", "scripts/a.sh"),
                 ("python3 scripts/a.py", "scripts/a.py"),
                 ("python scripts/a.py", "scripts/a.py"),
                 ("tsx scripts/a.ts", "scripts/a.ts"),
                 ("ts-node scripts/a.ts", "scripts/a.ts"))
        for cmd, path in cases:
            with self.subTest(cmd=cmd):
                self.assertEqual(self.chain(cmd, {}), [cmd, "file: " + path])

    def test_interpreter_flags_are_skipped(self):
        for cmd, path in (("node --trace-warnings scripts/a.js",
                           "scripts/a.js"),
                          ("bash -e scripts/a.sh", "scripts/a.sh"),
                          ("bash -ex scripts/a.sh", "scripts/a.sh"),
                          ("bash -euo pipefail scripts/a.sh",
                           "scripts/a.sh"),
                          ("zsh -x scripts/a.sh", "scripts/a.sh")):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.chain(cmd, {}), [cmd, "file: " + path])

    def test_interpreter_flags_with_values_are_skipped(self):
        for cmd, path in (
                ("node -r dotenv/config scripts/build.js", "scripts/build.js"),
                ("node --require dotenv/config scripts/build.js",
                 "scripts/build.js"),
                ("node --require=dotenv/config scripts/build.js",
                 "scripts/build.js"),
                ("node --import tsx scripts/build.js", "scripts/build.js"),
                ("node --loader ts-node/esm scripts/build.js",
                 "scripts/build.js"),
                ("node --experimental-loader=x scripts/build.js",
                 "scripts/build.js"),
                ("bash scripts/deploy.sh", "scripts/deploy.sh"),
                ("sh -e scripts/deploy.sh", "scripts/deploy.sh")):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.chain(cmd, {}), [cmd, "file: " + path])

    def test_module_and_inline_code_are_not_file_steps(self):
        for cmd in ("python3 -m pytest", "python -m http.server",
                    "node -e console.log(1)", "node --eval console.log(1)",
                    "node -p 1+1", "python3 -c print(1)",
                    "bash -c echo", "sh -ec echo", "python3 -mpytest"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.chain(cmd, {}), [cmd])

    def test_multi_line_command_splits_on_newlines(self):
        scripts = {"build": "echo b"}
        cmd = "npm ci\nnpm run build\n\nnode scripts/x.js"
        self.assertEqual(self.chain(cmd, scripts),
                         [cmd, "build: echo b", "file: scripts/x.js"])

    def test_env_prefix_before_interpreter(self):
        cmd = "NODE_ENV=production node scripts/build.js"
        self.assertEqual(self.chain(cmd, {}), [cmd, "file: scripts/build.js"])

    def test_direct_script_execution(self):
        for cmd, path in (("./scripts/deploy.sh", "./scripts/deploy.sh"),
                          ("scripts/deploy.sh --flag", "scripts/deploy.sh"),
                          ("tools/run.mjs --x", "tools/run.mjs")):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.chain(cmd, {}), [cmd, "file: " + path])

    def test_plain_tool_commands_add_no_steps(self):
        for cmd in ("next build", "vite build", "tsc", "echo hi"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.chain(cmd, {}), [cmd])

    def test_root_existence_note_found_and_not_found(self):
        root = self.make_tree({"scripts/exists.js": "// ok\n",
                               "scripts/dir/keep.txt": ""})
        cmd = ("node scripts/exists.js && node scripts/missing.js "
               "&& node scripts/dir")
        self.assertEqual(
            self.chain(cmd, {}, root),
            [cmd,
             "file: scripts/exists.js",
             "file: scripts/missing.js (not found in repo)",
             "file: scripts/dir (not found in repo)"])

    def test_root_note_applies_to_files_inside_script_bodies(self):
        root = self.make_tree({"scripts/build.js": "// ok\n"})
        scripts = {"build": "node scripts/build.js && bash ./gone.sh"}
        self.assertEqual(
            self.chain("npm run build", scripts, root),
            ["npm run build",
             "build: node scripts/build.js && bash ./gone.sh",
             "file: scripts/build.js",
             "file: ./gone.sh (not found in repo)"])

    def test_no_root_means_no_existence_note(self):
        self.assertEqual(self.chain("node nowhere.js", {}),
                         ["node nowhere.js", "file: nowhere.js"])

    def test_mutual_loop_is_cut_off(self):
        scripts = {"a": "npm run b", "b": "npm run a"}
        self.assertEqual(self.chain("npm run a", scripts),
                         ["npm run a", "a: npm run b", "b: npm run a"])

    def test_self_loop_is_cut_off(self):
        self.assertEqual(
            self.chain("npm run build", {"build": "npm run build"}),
            ["npm run build", "build: npm run build"])

    def test_depth_cutoff(self):
        scripts = {"s%d" % i: "npm run s%d" % (i + 1) for i in range(9)}
        scripts["s9"] = "echo done"
        expected = ["npm run s0"] + [
            "s%d: npm run s%d" % (i, i + 1)
            for i in range(forkpreview.MAX_DEPTH)]
        steps = self.chain("npm run s0", scripts)
        self.assertEqual(steps, expected)
        self.assertFalse(any(s.startswith("s9:") for s in steps))

    def test_compound_splitting(self):
        scripts = {n: "echo " + n for n in "abcd"}
        cmd = "npm run a && npm run b; npm run c || npm run d"
        self.assertEqual(
            self.chain(cmd, scripts),
            [cmd, "a: echo a", "b: echo b", "c: echo c", "d: echo d"])

    def test_pipe_splits_segments(self):
        cmd = "node a.js | node b.js"
        self.assertEqual(self.chain(cmd, {}),
                         [cmd, "file: a.js", "file: b.js"])

    def test_unknown_script_returns_just_the_command(self):
        for scripts in ({}, {"build": "echo b"}):
            with self.subTest(scripts=scripts):
                self.assertEqual(self.chain("npm run nope", scripts),
                                 ["npm run nope"])

    def test_empty_and_non_string_commands_do_not_crash(self):
        self.assertEqual(self.chain("", {"build": "echo b"}), [""])
        self.assertIsInstance(self.chain(None, {}), list)

    def test_pm_script_name_direct(self):
        cases = (("npm run build", "build"), ("npm run", None),
                 ("bun run build", "build"), ("bun build", None),
                 ("yarn", None), ("npm ci", None), ("echo hi", None),
                 ("pnpm --filter app run build:prod", "build:prod"))
        for seg, expected in cases:
            with self.subTest(seg=seg):
                self.assertEqual(forkpreview.pm_script_name(seg), expected)


# 2. Env classification


class EnvClassificationTests(unittest.TestCase):
    def check(self, names, expected):
        for name in names:
            with self.subTest(name=name):
                self.assertEqual(forkpreview.classify_env_name(name), expected)

    def test_secret_names(self):
        self.check(("DATABASE_URL", "SUPABASE_SERVICE_ROLE_KEY",
                    "STRIPE_SECRET_KEY", "NEXTAUTH_SECRET", "GITHUB_TOKEN",
                    "SENTRY_DSN", "DB_PASSWORD", "DB_PASSWD", "PRIVATE_KEY",
                    "AWS_SECRET_ACCESS_KEY", "STRIPE_APIKEY",
                    "GITHUB_CLIENT_SECRET", "api_key"), "secret")

    def test_public_names(self):
        self.check(("NEXT_PUBLIC_SUPABASE_URL", "VITE_API_URL",
                    "NUXT_PUBLIC_API_URL", "GATSBY_API_URL"), "public")

    def test_secret_behind_public_prefix(self):
        self.check(("NEXT_PUBLIC_STRIPE_SECRET_KEY", "VITE_API_TOKEN",
                    "PUBLIC_API_KEY", "REACT_APP_SECRET",
                    "EXPO_PUBLIC_TOKEN", "NEXT_PUBLIC_API_KEY"),
                   "secret-public")

    def test_benign_names_are_not_secret(self):
        for name in ("NEXT_PUBLIC_SUPABASE_ANON_KEY", "STRIPE_PUBLISHABLE_KEY",
                     "VITE_PUBLIC_KEY", "NEXT_PUBLIC_RECAPTCHA_SITE_KEY",
                     "GOOGLE_CLIENT_ID"):
            with self.subTest(name=name):
                self.assertFalse(forkpreview.has_secret_look(name))
                self.assertNotIn(forkpreview.classify_env_name(name),
                                 ("secret", "secret-public"))

    def test_benign_names_keep_their_public_prefix_class(self):
        self.assertEqual(
            forkpreview.classify_env_name("NEXT_PUBLIC_SUPABASE_ANON_KEY"),
            "public")
        self.assertEqual(
            forkpreview.classify_env_name("STRIPE_PUBLISHABLE_KEY"), "plain")

    def test_plain_names(self):
        self.check(("NODE_VERSION", "API_URL", "PORT", "LOG_LEVEL"), "plain")

    def test_tokens_match_whole_words_only(self):
        self.check(("KEYBOARD_LAYOUT", "MONKEY_ID", "AUTHOR_NAME",
                    "TOKENIZER_MODE"), "plain")


# 3. Netlify parsing


class NetlifyParsingTests(unittest.TestCase):
    TOML = (
        "# top comment\n"
        "[build]\n"
        '  command = "npm run build"  # build it\n'
        '  publish = "dist"\n'
        "\n"
        "[build.environment]\n"
        '  NODE_VERSION = "20"\n'
        '  NPM_TOKEN = "planted-netlify-value"\n'
        "\n"
        "[context.production]\n"
        '  command = "npm run build:prod"\n'
        "\n"
        "[context.production.environment]\n"
        '  PROD_API_KEY = "x"\n'
        "\n"
        "[context.deploy-preview]\n"
        "  command = 'npm run build:preview' # preview\n"
        "\n"
        "[functions]\n"
        '  command = "ignored-functions-command"\n'
        "\n"
        "[dev]\n"
        '  command = "ignored-dev-command"\n'
        "\n"
        "[[plugins]]\n"
        '  package = "@netlify/plugin-nextjs"\n'
        "\n"
        "[[plugins]]\n"
        '  package = "netlify-plugin-cache"  # cache\n'
    )

    def setUp(self):
        self.parsed = forkpreview.parse_netlify_toml(self.TOML)

    def test_build_and_context_commands(self):
        self.assertEqual(
            self.parsed["commands"],
            [("build", "npm run build"),
             ("context.production", "npm run build:prod"),
             ("context.deploy-preview", "npm run build:preview")])

    def test_command_in_functions_and_dev_is_ignored(self):
        commands = [c for _, c in self.parsed["commands"]]
        self.assertNotIn("ignored-functions-command", commands)
        self.assertNotIn("ignored-dev-command", commands)

    def test_env_keys_are_names_only(self):
        self.assertEqual(
            self.parsed["env_keys"],
            [("build.environment", "NODE_VERSION"),
             ("build.environment", "NPM_TOKEN"),
             ("context.production.environment", "PROD_API_KEY")])
        self.assertNotIn("planted-netlify-value", repr(self.parsed))

    def test_plugins(self):
        self.assertEqual(self.parsed["plugins"],
                         ["@netlify/plugin-nextjs", "netlify-plugin-cache"])

    def test_quoted_values_with_trailing_comments(self):
        text = ("[build]\n"
                '  command = "echo # not a comment"  # real comment\n')
        self.assertEqual(forkpreview.parse_netlify_toml(text)["commands"],
                         [("build", "echo # not a comment")])

    def test_unquoted_value_drops_trailing_comment(self):
        text = "[build]\n  command = npm run x # why\n"
        self.assertEqual(forkpreview.parse_netlify_toml(text)["commands"],
                         [("build", "npm run x")])

    def test_triple_quoted_commands(self):
        one_line = '[build]\ncommand = """npm run build"""\n'
        self.assertEqual(
            forkpreview.parse_netlify_toml(one_line)["commands"],
            [("build", "npm run build")])
        multi = ('[build]\ncommand = """\nnpm ci\nnpm run build\n"""\n'
                 'publish = "dist"\n')
        self.assertEqual(
            forkpreview.parse_netlify_toml(multi)["commands"],
            [("build", "npm ci\nnpm run build")])

    def test_escaped_quotes_in_basic_strings(self):
        text = ('[build]\n'
                'command = "echo \\"hi\\" && npm run build"  # note\n')
        self.assertEqual(forkpreview.parse_netlify_toml(text)["commands"],
                         [("build", 'echo "hi" && npm run build')])
        text = '[build]\ncommand = "a\\\\b \\"c\\""\n'
        self.assertEqual(forkpreview.parse_netlify_toml(text)["commands"],
                         [("build", 'a\\b "c"')])

    def test_single_quoted_strings_stay_literal(self):
        text = "[build]\ncommand = 'echo \\\"hi\\\"'\n"
        self.assertEqual(forkpreview.parse_netlify_toml(text)["commands"],
                         [("build", 'echo \\"hi\\"')])

    def test_empty_input(self):
        self.assertEqual(forkpreview.parse_netlify_toml(""),
                         {"commands": [], "env_keys": [], "plugins": []})


# 4. Fixtures end to end


class FixtureScanTests(TreeTestCase):
    def test_vercel_exposed(self):
        r = forkpreview.scan(fixture("vercel-exposed"))
        self.assertEqual(r["verdict"], "EXPOSED")
        self.assertEqual(r["platforms"], ["vercel"])
        self.assertEqual(
            self.rules(r),
            ["FORK-BUILD-COMMAND", "INSTALL-HOOK", "SECRET-ENV",
             "NO-APPROVAL-EVIDENCE"])
        self.assertEqual([f["severity"] for f in r["findings"]],
                         ["HIGH", "HIGH", "HIGH", "MEDIUM"])
        self.assertEqual(r["install_hooks"],
                         {"postinstall": "node scripts/setup.js"})
        self.assertEqual(len(r["commands"]), 1)
        self.assertEqual(r["commands"][0]["source"], "vercel.json buildCommand")
        self.assertEqual(
            r["commands"][0]["chain"],
            ["npm run build",
             "build: node scripts/build.js && next build",
             "file: scripts/build.js"])
        self.assertEqual(
            {e["name"]: e["class"] for e in r["env"]},
            {"DATABASE_URL": "secret",
             "NEXT_PUBLIC_SUPABASE_URL": "public",
             "SUPABASE_SERVICE_ROLE_KEY": "secret"})
        self.assertEqual(self.finding(r, "SECRET-ENV")["details"],
                         ["DATABASE_URL (src/db.ts)",
                          "SUPABASE_SERVICE_ROLE_KEY (src/db.ts)"])
        self.assertEqual(
            self.finding(r, "INSTALL-HOOK")["details"],
            ["package.json scripts.postinstall: node scripts/setup.js"])
        self.assertEqual(
            self.finding(r, "FORK-BUILD-COMMAND")["details"],
            ["vercel.json buildCommand: npm run build",
             "  -> build: node scripts/build.js && next build",
             "  -> file: scripts/build.js"])
        self.assertEqual(r["files_scanned"], 3)
        self.assertFalse(r["scan_truncated"])

    def test_vercel_exposed_no_approval_evidence_is_an_honest_limit(self):
        r = forkpreview.scan(fixture("vercel-exposed"))
        f = self.finding(r, "NO-APPROVAL-EVIDENCE")
        self.assertEqual(f["severity"], "MEDIUM")
        self.assertIn("vercel", f["message"])
        self.assertIn("dashboard", f["message"])
        self.assertEqual(f["details"], [])

    def test_netlify_exposed(self):
        r = forkpreview.scan(fixture("netlify-exposed"))
        self.assertEqual(r["verdict"], "EXPOSED")
        self.assertEqual(r["platforms"], ["netlify"])
        self.assertEqual(r["plugins"], ["@netlify/plugin-nextjs"])
        self.assertEqual(
            self.rules(r),
            ["FORK-BUILD-COMMAND", "SECRET-ENV", "NO-APPROVAL-EVIDENCE"])
        self.assertEqual(r["commands"][0]["source"],
                         "netlify.toml [build] command")
        self.assertEqual(r["commands"][0]["chain"],
                         ["npm run build", "build: vite build"])
        self.assertEqual(
            {e["name"]: e["class"] for e in r["env"]},
            {"NODE_VERSION": "plain", "STRIPE_SECRET_KEY": "secret",
             "VITE_API_URL": "public"})
        sources = {e["name"]: e["sources"] for e in r["env"]}
        self.assertEqual(sources["STRIPE_SECRET_KEY"], [".env.example"])
        self.assertEqual(sources["NODE_VERSION"],
                         ["netlify.toml [build.environment]"])
        self.assertEqual(self.finding(r, "SECRET-ENV")["details"],
                         ["STRIPE_SECRET_KEY (.env.example)"])
        self.assertEqual(r["install_hooks"], {})
        self.assertEqual(r["files_scanned"], 0)

    def test_netlify_plugin_is_rendered(self):
        text = forkpreview.render_text(
            forkpreview.scan(fixture("netlify-exposed")))
        self.assertIn("Netlify plugins: @netlify/plugin-nextjs",
                      text.splitlines())

    def test_public_secret(self):
        r = forkpreview.scan(fixture("public-secret"))
        self.assertEqual(r["verdict"], "EXPOSED")
        self.assertEqual(
            self.rules(r),
            ["PUBLIC-SECRET", "FORK-BUILD-COMMAND", "NO-APPROVAL-EVIDENCE"])
        self.assertEqual(r["findings"][0]["severity"], "CRITICAL")
        self.assertEqual(r["findings"][0]["details"],
                         ["NEXT_PUBLIC_STRIPE_SECRET_KEY (src/app.js)"])
        self.assertNotIn("SECRET-ENV", self.rules(r))
        self.assertEqual(r["commands"][0]["chain"], ["next build"])
        self.assertEqual([e["class"] for e in r["env"]], ["secret-public"])

    def test_clean_static(self):
        r = forkpreview.scan(fixture("clean-static"))
        self.assertEqual(r["verdict"], "NO-PREVIEW")
        self.assertEqual(r["findings"], [])
        self.assertEqual(r["platforms"], [])
        self.assertEqual(r["commands"], [])
        self.assertEqual(r["env"], [])
        self.assertEqual(r["files_scanned"], 0)

    def test_result_schema(self):
        r = forkpreview.scan(fixture("vercel-exposed"))
        self.assertEqual(
            set(r),
            {"tool", "version", "path", "platforms", "plugins", "commands",
             "install_hooks", "env", "files_scanned", "scan_truncated",
             "findings", "verdict"})
        self.assertEqual(r["tool"], "forkpreview")
        self.assertEqual(r["version"], forkpreview.VERSION)
        self.assertEqual(set(r["commands"][0]),
                         {"source", "command", "chain"})
        self.assertEqual(set(r["env"][0]), {"name", "class", "sources"})
        self.assertEqual(set(r["findings"][0]),
                         {"rule", "severity", "message", "details"})

    def test_result_round_trips_through_json(self):
        r = forkpreview.scan(fixture("netlify-exposed"))
        self.assertEqual(json.loads(json.dumps(r)), r)

    def test_text_rendering_of_vercel_exposed(self):
        path = fixture("vercel-exposed")
        lines = forkpreview.render_text(forkpreview.scan(path)).splitlines()
        self.assertEqual(lines[0],
                         "forkpreview %s: %s" % (forkpreview.VERSION, path))
        for expected in (
                "Platforms: vercel",
                "Build commands:",
                "  vercel.json buildCommand: npm run build",
                "    -> build: node scripts/build.js && next build",
                "    -> file: scripts/build.js",
                "Env names: 3 (2 secret-looking, 0 behind public prefix and "
                "secret-looking, 1 public, 0 other)",
                "Code files scanned: 3",
                "Findings:"):
            with self.subTest(line=expected):
                self.assertIn(expected, lines)
        self.assertEqual(lines[-1], "Verdict: EXPOSED")

    def test_text_rendering_of_public_secret_lists_critical_first(self):
        lines = forkpreview.render_text(
            forkpreview.scan(fixture("public-secret"))).splitlines()
        start = lines.index("Findings:")
        self.assertTrue(lines[start + 1].startswith("  [CRITICAL] PUBLIC-SECRET"))
        self.assertIn("Env names: 1 (0 secret-looking, 1 behind public "
                      "prefix and secret-looking, 0 public, 0 other)", lines)

    def test_text_rendering_of_clean_static(self):
        lines = forkpreview.render_text(
            forkpreview.scan(fixture("clean-static"))).splitlines()
        self.assertIn("Platforms: none", lines)
        self.assertIn("Findings: none", lines)
        self.assertNotIn("Build commands:", lines)
        self.assertEqual(lines[-1], "Verdict: NO-PREVIEW")

    def test_trailing_slash_is_not_part_of_the_displayed_path(self):
        path = fixture("clean-static")
        self.assertEqual(forkpreview.scan(path + "/")["path"], path)


# 5. Verdicts from temp trees


class VerdictTests(TreeTestCase):
    def test_review_when_only_medium_findings(self):
        r = forkpreview.scan(self.make_tree({"vercel.json": "{}"}))
        self.assertEqual(r["verdict"], "REVIEW")
        self.assertEqual(self.rules(r), ["NO-APPROVAL-EVIDENCE"])

    def test_clean_with_build_script_and_no_platform(self):
        r = forkpreview.scan(self.make_tree(
            {"package.json": pkg(build="vite build")}))
        self.assertEqual(r["verdict"], "CLEAN")
        self.assertEqual(r["findings"], [])
        self.assertEqual(r["platforms"], [])

    def test_no_preview_for_plain_html(self):
        r = forkpreview.scan(self.make_tree({"index.html": "<html>hi</html>"}))
        self.assertEqual(r["verdict"], "NO-PREVIEW")
        self.assertEqual(r["findings"], [])

    def test_test_script_alone_is_not_a_build_script(self):
        r = forkpreview.scan(self.make_tree({"package.json": pkg(test="jest")}))
        self.assertEqual(r["verdict"], "NO-PREVIEW")

    def test_every_build_script_name_counts_without_a_platform(self):
        for name in forkpreview.BUILD_SCRIPTS:
            with self.subTest(script=name):
                r = forkpreview.scan(self.make_tree(
                    {"package.json": pkg(**{name: "echo x"})}))
                self.assertEqual(r["verdict"], "CLEAN")

    def test_exposed_via_install_hook_alone_with_platform(self):
        r = forkpreview.scan(self.make_tree({
            "vercel.json": "{}",
            "package.json": pkg(postinstall="node setup.js")}))
        self.assertEqual(r["verdict"], "EXPOSED")
        self.assertEqual(self.rules(r),
                         ["INSTALL-HOOK", "NO-APPROVAL-EVIDENCE"])
        self.assertEqual(r["commands"], [])

    def test_install_hooks_without_platform_are_listed_but_not_a_finding(self):
        r = forkpreview.scan(self.make_tree(
            {"package.json": pkg(postinstall="node setup.js")}))
        self.assertEqual(r["verdict"], "CLEAN")
        self.assertEqual(r["install_hooks"], {"postinstall": "node setup.js"})
        self.assertEqual(r["findings"], [])

    def test_install_hooks_are_reported_in_hook_order(self):
        r = forkpreview.scan(self.make_tree({
            "vercel.json": "{}",
            "package.json": pkg(prepare="p", postinstall="q", install="i",
                                preinstall="x", prepublish="ignored")}))
        self.assertEqual(list(r["install_hooks"]),
                         ["preinstall", "install", "postinstall", "prepare"])
        self.assertEqual(
            self.finding(r, "INSTALL-HOOK")["details"],
            ["package.json scripts.preinstall: x",
             "package.json scripts.install: i",
             "package.json scripts.postinstall: q",
             "package.json scripts.prepare: p"])

    def test_platform_default_build_command_comes_from_package_json(self):
        r = forkpreview.scan(self.make_tree({
            "vercel.json": "{}",
            "package.json": pkg(build="node scripts/b.js")}))
        self.assertEqual(r["verdict"], "EXPOSED")
        self.assertEqual(r["commands"][0]["source"],
                         "package.json (platform default)")
        self.assertEqual(
            r["commands"][0]["chain"],
            ["npm run build", "build: node scripts/b.js",
             "file: scripts/b.js (not found in repo)"])

    def test_explicit_command_suppresses_the_platform_default(self):
        r = forkpreview.scan(self.make_tree({
            "vercel.json": json.dumps({"buildCommand": "next build"}),
            "package.json": pkg(build="vite build")}))
        self.assertEqual([c["source"] for c in r["commands"]],
                         ["vercel.json buildCommand"])

    def test_vercel_build_and_install_commands(self):
        r = forkpreview.scan(self.make_tree({
            "vercel.json": json.dumps({
                "installCommand": "npm ci && node scripts/pre.js",
                "buildCommand": "pnpm build"}),
            "package.json": pkg(build="echo b"),
            "scripts/pre.js": "// pre\n"}))
        self.assertEqual([c["source"] for c in r["commands"]],
                         ["vercel.json buildCommand",
                          "vercel.json installCommand"])
        self.assertEqual(r["commands"][0]["chain"],
                         ["pnpm build", "build: echo b"])
        self.assertEqual(r["commands"][1]["chain"],
                         ["npm ci && node scripts/pre.js",
                          "file: scripts/pre.js"])

    def test_blank_or_non_string_vercel_commands_are_ignored(self):
        r = forkpreview.scan(self.make_tree({
            "vercel.json": json.dumps({"buildCommand": "   ",
                                       "installCommand": 5})}))
        self.assertEqual(r["commands"], [])
        self.assertEqual(r["verdict"], "REVIEW")

    def test_netlify_context_commands_get_their_own_sources(self):
        toml = ('[build]\ncommand = "npm run build"\n'
                '[context.production]\ncommand = "npm run build:prod"\n'
                '[context.deploy-preview]\ncommand = "npm run build:preview"\n')
        r = forkpreview.scan(self.make_tree({"netlify.toml": toml}))
        self.assertEqual(
            [c["source"] for c in r["commands"]],
            ["netlify.toml [build] command",
             "netlify.toml [context.production] command",
             "netlify.toml [context.deploy-preview] command"])

    def test_multi_line_netlify_command_traces_the_build_script(self):
        toml = '[build]\ncommand = """\nnpm ci\nnpm run build\n"""\n'
        r = forkpreview.scan(self.make_tree({
            "netlify.toml": toml,
            "package.json": pkg(build="node scripts/build.js"),
            "scripts/build.js": "// ok\n"}))
        self.assertEqual(
            r["commands"][0]["chain"],
            ["npm ci\nnpm run build", "build: node scripts/build.js",
             "file: scripts/build.js"])

    def test_empty_netlify_command_is_not_a_command(self):
        r = forkpreview.scan(self.make_tree(
            {"netlify.toml": '[build]\ncommand = ""\n'}))
        self.assertEqual(r["commands"], [])
        self.assertEqual(r["verdict"], "REVIEW")

    def test_both_platforms(self):
        r = forkpreview.scan(self.make_tree({
            "vercel.json": "{}", "netlify.toml": "[build]\n"}))
        self.assertEqual(r["platforms"], ["vercel", "netlify"])
        self.assertIn("vercel, netlify",
                      self.finding(r, "NO-APPROVAL-EVIDENCE")["message"])

    def test_secrets_without_a_platform_do_not_produce_findings(self):
        r = forkpreview.scan(self.make_tree({
            "package.json": pkg(build="vite build"),
            "src/a.js": "const k = process.env.STRIPE_SECRET_KEY;\n"}))
        self.assertEqual(r["verdict"], "CLEAN")
        self.assertEqual([e["name"] for e in r["env"]], ["STRIPE_SECRET_KEY"])

    def test_finding_details_show_at_most_two_sources(self):
        files = {"vercel.json": "{}"}
        for name in ("a.js", "b.js", "c.js"):
            files[name] = "const k = process.env.FOO_SECRET;\n"
        r = forkpreview.scan(self.make_tree(files))
        self.assertEqual(self.finding(r, "SECRET-ENV")["details"],
                         ["FOO_SECRET (a.js, b.js)"])

    def test_platform_env_keys_merge_with_code_references(self):
        r = forkpreview.scan(self.make_tree({
            "vercel.json": json.dumps(
                {"env": {"STRIPE_SECRET_KEY": "x"}}),
            "src/a.js": "const k = process.env.STRIPE_SECRET_KEY;\n"}))
        env = {e["name"]: e for e in r["env"]}
        self.assertEqual(env["STRIPE_SECRET_KEY"]["sources"],
                         ["src/a.js", "vercel.json env"])
        self.assertEqual(self.finding(r, "SECRET-ENV")["details"],
                         ["STRIPE_SECRET_KEY (src/a.js, vercel.json env)"])

    def test_netlify_env_keys_are_collected_by_name(self):
        toml = ("[context.production.environment]\n"
                '  STRIPE_SECRET_KEY = "x"\n')
        r = forkpreview.scan(self.make_tree({"netlify.toml": toml}))
        self.assertEqual(
            [(e["name"], e["class"], e["sources"]) for e in r["env"]],
            [("STRIPE_SECRET_KEY", "secret",
              ["netlify.toml [context.production.environment]"])])


# 6. Secret safety


class SecretSafetyTests(TreeTestCase):
    DOTENV = "planted-dotenv-value-48151623"
    LOCAL = "planted-local-value-16234815"
    EXAMPLE = "planted-example-value-23421"
    VERCEL = "planted-vercel-value-777"
    VERCEL_BUILD = "planted-vercel-build-value-888"
    TOML = "planted-toml-value-999"

    def planted_tree(self):
        return self.make_tree({
            ".env": "ONLY_IN_DOTENV_TOKEN=%s\nSHARED_API_KEY=%s\n"
                    % (self.DOTENV, self.DOTENV),
            ".env.local": "ONLY_IN_LOCAL_TOKEN=%s\n" % self.LOCAL,
            ".env.example": "SHARED_API_KEY=%s\n"
                            "export EXAMPLE_ONLY_SECRET=%s\n"
                            "# COMMENTED_OUT_KEY=1\n"
                            "PLAIN_SETTING=\n" % (self.EXAMPLE, self.EXAMPLE),
            "vercel.json": json.dumps({
                "buildCommand": "npm run build",
                "env": {"VERCEL_ENV_PASSWORD": self.VERCEL},
                "build": {"env": {"VERCEL_BUILD_TOKEN": self.VERCEL_BUILD}}}),
            "netlify.toml": "[build.environment]\n"
                            '  NETLIFY_ENV_SECRET = "%s"\n' % self.TOML,
            "package.json": pkg(build="echo build"),
            "src/app.js": "const k = process.env.CODE_REF_KEY;\n",
        })

    def planted_values(self):
        return (self.DOTENV, self.LOCAL, self.EXAMPLE, self.VERCEL,
                self.VERCEL_BUILD, self.TOML)

    def test_real_dotenv_files_are_never_read(self):
        root = self.planted_tree()
        names = forkpreview.collect_env_names(root)["names"]
        for name in ("ONLY_IN_DOTENV_TOKEN", "ONLY_IN_LOCAL_TOKEN"):
            self.assertNotIn(name, names)
        self.assertEqual(names["SHARED_API_KEY"], [".env.example"])

    def test_example_files_give_names_only(self):
        names = forkpreview.collect_env_names(self.planted_tree())["names"]
        self.assertIn("EXAMPLE_ONLY_SECRET", names)
        self.assertIn("PLAIN_SETTING", names)
        self.assertNotIn("COMMENTED_OUT_KEY", names)

    def test_all_example_file_spellings_are_collected(self):
        for fname in forkpreview.ENV_EXAMPLE_NAMES:
            with self.subTest(fname=fname):
                root = self.make_tree({fname: "SOME_NAME=1\n"})
                self.assertEqual(
                    forkpreview.collect_env_names(root)["names"],
                    {"SOME_NAME": [fname]})

    def test_example_file_in_subdirectory_reports_relative_source(self):
        root = self.make_tree({"web/.env.example": "WEB_NAME=\n"})
        self.assertEqual(forkpreview.collect_env_names(root)["names"],
                         {"WEB_NAME": ["web/.env.example"]})

    def test_platform_config_env_gives_names_only(self):
        result = forkpreview.scan(self.planted_tree())
        sources = {e["name"]: e["sources"] for e in result["env"]}
        self.assertEqual(sources["VERCEL_ENV_PASSWORD"], ["vercel.json env"])
        self.assertEqual(sources["VERCEL_BUILD_TOKEN"],
                         ["vercel.json build.env"])
        self.assertEqual(sources["NETLIFY_ENV_SECRET"],
                         ["netlify.toml [build.environment]"])
        self.assertEqual(sources["CODE_REF_KEY"], ["src/app.js"])

    def test_no_dotenv_only_names_in_scan_result(self):
        result = forkpreview.scan(self.planted_tree())
        names = {e["name"] for e in result["env"]}
        self.assertNotIn("ONLY_IN_DOTENV_TOKEN", names)
        self.assertNotIn("ONLY_IN_LOCAL_TOKEN", names)
        self.assertNotIn("COMMENTED_OUT_KEY", names)

    def test_planted_values_never_appear_in_any_output(self):
        root = self.planted_tree()
        result = forkpreview.scan(root)
        outputs = {
            "render_text": forkpreview.render_text(result),
            "render_text quiet": forkpreview.render_text(result, quiet=True),
            "json.dumps": json.dumps(result, indent=2),
            "repr": repr(result),
        }
        for argv in ([root], [root, "--quiet"], [root, "--json"]):
            _, out, err = self.run_main(*argv)
            outputs["main %s" % " ".join(argv[1:])] = out + err
        for label, text in outputs.items():
            for value in self.planted_values():
                with self.subTest(output=label, value=value):
                    self.assertNotIn(value, text)

    def test_names_do_show_up_in_output(self):
        text = forkpreview.render_text(forkpreview.scan(self.planted_tree()))
        self.assertIn("VERCEL_ENV_PASSWORD", text)
        self.assertIn("VERCEL_BUILD_TOKEN", text)
        self.assertIn("NETLIFY_ENV_SECRET", text)


# 7. Env references in code


class EnvReferenceTests(TreeTestCase):
    def collect(self, files):
        return forkpreview.collect_env_names(self.make_tree(files))

    def test_each_reference_pattern(self):
        cases = (
            ("a.js", "const x = process.env.REF_DOT;", "REF_DOT"),
            ("a.js", 'const x = process.env["REF_DQ"];', "REF_DQ"),
            ("a.js", "const x = process.env['REF_SQ'];", "REF_SQ"),
            ("a.js", 'const x = process.env[ "REF_SPACED" ];', "REF_SPACED"),
            ("a.ts", "const x = import.meta.env.REF_META;", "REF_META"),
            ("a.ts", 'const x = Deno.env.get("REF_DENO");', "REF_DENO"),
            ("a.ts", "const x = Deno.env.get( 'REF_DENO2' );", "REF_DENO2"),
            ("a.py", 'x = os.environ["REF_PY_ITEM"]', "REF_PY_ITEM"),
            ("a.py", 'x = os.environ.get("REF_PY_GET")', "REF_PY_GET"),
            ("a.py", 'x = os.getenv("REF_PY_GETENV")', "REF_PY_GETENV"),
            ("a.py", "x = os.getenv('REF_PY_DEFAULT', 'd')", "REF_PY_DEFAULT"),
        )
        for fname, line, name in cases:
            with self.subTest(name=name):
                names = self.collect({fname: line + "\n"})["names"]
                self.assertEqual(names, {name: [fname]})

    def test_sources_are_relative_posix_paths_in_walk_order(self):
        names = self.collect({
            "src/a.js": "process.env.SHARED;\n",
            "lib/z.py": 'os.getenv("SHARED")\n',
        })["names"]
        self.assertEqual(names, {"SHARED": ["lib/z.py", "src/a.js"]})

    def test_same_name_twice_in_one_file_lists_one_source(self):
        names = self.collect(
            {"a.js": "process.env.DUP; process.env.DUP;\n"})["names"]
        self.assertEqual(names, {"DUP": ["a.js"]})

    def test_skipped_directories(self):
        result = self.collect({
            "src/keep.js": "process.env.KEEP_ME;\n",
            "node_modules/pkg/index.js": "process.env.IN_NODE_MODULES;\n",
            ".git/hook.js": "process.env.IN_GIT;\n",
            "dist/out.js": "process.env.IN_DIST;\n",
            "build/out.js": "process.env.IN_BUILD;\n",
            ".next/out.js": "process.env.IN_NEXT;\n",
            "src/node_modules/deep.js": "process.env.IN_NESTED_NM;\n",
        })
        self.assertEqual(list(result["names"]), ["KEEP_ME"])
        self.assertEqual(result["files_scanned"], 1)

    def test_non_code_files_are_not_scanned(self):
        result = self.collect({"notes.txt": "process.env.IN_TXT\n",
                               "data.json": '{"a": "process.env.IN_JSON"}'})
        self.assertEqual(result["names"], {})
        self.assertEqual(result["files_scanned"], 0)

    def test_files_scanned_counts_code_files_only(self):
        result = self.collect({
            "a.js": "", "b.ts": "", "c.py": "", "README.md": "",
            ".env.example": "X=1\n"})
        self.assertEqual(result["files_scanned"], 3)
        self.assertFalse(result["truncated"])

    def test_scan_cap_sets_truncated(self):
        root = self.make_tree({"f%d.js" % i: "process.env.N%d;\n" % i
                               for i in range(5)})
        with mock.patch.object(forkpreview, "MAX_CODE_FILES", 3):
            result = forkpreview.collect_env_names(root)
            scanned = forkpreview.scan(root)
        self.assertEqual(result["files_scanned"], 3)
        self.assertTrue(result["truncated"])
        self.assertTrue(scanned["scan_truncated"])
        with mock.patch.object(forkpreview, "MAX_CODE_FILES", 3):
            text = forkpreview.render_text(scanned)
        self.assertIn("Code files scanned: 3 (cap reached, scan incomplete)",
                      text.splitlines())


# 8. CLI


class CliTests(TreeTestCase):
    def test_exit_1_for_exposed(self):
        code, out, err = self.run_main(fixture("vercel-exposed"))
        self.assertEqual(code, 1)
        self.assertEqual(out.splitlines()[-1], "Verdict: EXPOSED")
        self.assertEqual(err, "")

    def test_exit_0_for_clean_static(self):
        code, out, _ = self.run_main(fixture("clean-static"))
        self.assertEqual(code, 0)
        self.assertEqual(out.splitlines()[-1], "Verdict: NO-PREVIEW")

    def test_exit_0_for_clean(self):
        root = self.make_tree({"package.json": pkg(build="vite build")})
        code, out, _ = self.run_main(root)
        self.assertEqual(code, 0)
        self.assertEqual(out.splitlines()[-1], "Verdict: CLEAN")

    def test_exit_1_for_review(self):
        root = self.make_tree({"vercel.json": "{}"})
        code, out, _ = self.run_main(root)
        self.assertEqual(code, 1)
        self.assertEqual(out.splitlines()[-1], "Verdict: REVIEW")

    def test_exit_2_for_missing_directory(self):
        missing = os.path.join(self.make_tree({}), "does-not-exist")
        code, out, err = self.run_main(missing)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("not a directory", err)
        self.assertIn(missing, err)

    def test_exit_2_when_path_is_a_file(self):
        root = self.make_tree({"file.txt": "x"})
        code, out, err = self.run_main(os.path.join(root, "file.txt"))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("not a directory", err)

    def test_json_output(self):
        path = fixture("vercel-exposed")
        code, out, _ = self.run_main(path, "--json")
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(data["verdict"], "EXPOSED")
        self.assertEqual(data["path"], path)
        self.assertEqual([f["rule"] for f in data["findings"]],
                         ["FORK-BUILD-COMMAND", "INSTALL-HOOK", "SECRET-ENV",
                          "NO-APPROVAL-EVIDENCE"])
        self.assertEqual(data["commands"][0]["command"], "npm run build")
        self.assertEqual(data, forkpreview.scan(path))

    def test_json_output_for_clean_static(self):
        code, out, _ = self.run_main(fixture("clean-static"), "--json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["verdict"], "NO-PREVIEW")
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["commands"], [])

    def test_quiet_output(self):
        code, out, _ = self.run_main(fixture("vercel-exposed"), "--quiet")
        self.assertEqual(code, 1)
        self.assertEqual(
            out.splitlines(),
            ["HIGH FORK-BUILD-COMMAND", "HIGH INSTALL-HOOK",
             "HIGH SECRET-ENV", "MEDIUM NO-APPROVAL-EVIDENCE",
             "Verdict: EXPOSED"])

    def test_quiet_output_with_critical_first(self):
        _, out, _ = self.run_main(fixture("public-secret"), "--quiet")
        self.assertEqual(
            out.splitlines(),
            ["CRITICAL PUBLIC-SECRET", "HIGH FORK-BUILD-COMMAND",
             "MEDIUM NO-APPROVAL-EVIDENCE", "Verdict: EXPOSED"])

    def test_quiet_output_with_no_findings(self):
        _, out, _ = self.run_main(fixture("clean-static"), "--quiet")
        self.assertEqual(out.splitlines(), ["Verdict: NO-PREVIEW"])

    def test_unknown_flag_is_a_usage_error(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as cm:
            forkpreview.main(["--no-such-flag"])
        self.assertEqual(cm.exception.code, 2)
        self.assertIn("usage", err.getvalue())

    def test_script_runs_as_a_subprocess(self):
        proc = subprocess.run(
            [sys.executable, "-I", SCRIPT, fixture("vercel-exposed"), "--json"],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(json.loads(proc.stdout)["verdict"], "EXPOSED")
        proc = subprocess.run(
            [sys.executable, "-I", SCRIPT, fixture("clean-static")],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.splitlines()[-1], "Verdict: NO-PREVIEW")


# 9. Determinism


class DeterminismTests(TreeTestCase):
    def test_scan_twice_gives_equal_dicts(self):
        for name in ("vercel-exposed", "netlify-exposed", "public-secret",
                     "clean-static"):
            with self.subTest(fixture=name):
                self.assertEqual(forkpreview.scan(fixture(name)),
                                 forkpreview.scan(fixture(name)))

    def test_render_text_twice_is_equal(self):
        for name in ("vercel-exposed", "netlify-exposed", "public-secret",
                     "clean-static"):
            with self.subTest(fixture=name):
                path = fixture(name)
                self.assertEqual(
                    forkpreview.render_text(forkpreview.scan(path)),
                    forkpreview.render_text(forkpreview.scan(path)))
                self.assertEqual(
                    forkpreview.render_text(forkpreview.scan(path), quiet=True),
                    forkpreview.render_text(forkpreview.scan(path), quiet=True))

    def test_json_output_twice_is_byte_identical(self):
        path = fixture("netlify-exposed")
        self.assertEqual(self.run_main(path, "--json"),
                         self.run_main(path, "--json"))

    def test_env_list_is_sorted_by_name(self):
        root = self.make_tree({
            "z.js": "process.env.ZED;\n", "a.js": "process.env.ALPHA;\n",
            "m.js": "process.env.MID;\n"})
        names = [e["name"] for e in forkpreview.scan(root)["env"]]
        self.assertEqual(names, ["ALPHA", "MID", "ZED"])


# 10. Robustness


class RobustnessTests(TreeTestCase):
    def test_empty_directory_is_no_preview(self):
        r = forkpreview.scan(self.make_tree({}))
        self.assertEqual(r["verdict"], "NO-PREVIEW")
        self.assertEqual(r["findings"], [])
        self.assertEqual(r["env"], [])
        self.assertEqual(r["files_scanned"], 0)

    def test_malformed_package_json_does_not_crash(self):
        for label, content in (("syntax", "{not json"),
                               ("list", "[]"),
                               ("string", '"hello"'),
                               ("bad utf8", b"\xff\xfe{"),
                               ("empty", "")):
            with self.subTest(case=label):
                root = self.make_tree({"package.json": content})
                r = forkpreview.scan(root)
                self.assertEqual(r["verdict"], "NO-PREVIEW")
                self.assertEqual(r["install_hooks"], {})

    def test_malformed_package_json_with_a_platform_is_review(self):
        r = forkpreview.scan(self.make_tree({
            "package.json": "{not json", "vercel.json": "{}"}))
        self.assertEqual(r["verdict"], "REVIEW")

    def test_scripts_with_wrong_shapes_are_ignored(self):
        for label, content in (
                ("list", {"scripts": ["build"]}),
                ("null", {"scripts": None}),
                ("number values", {"scripts": {"build": 1, "install": None}})):
            with self.subTest(case=label):
                root = self.make_tree({"package.json": json.dumps(content)})
                self.assertEqual(forkpreview.read_package_scripts(root), {})
                self.assertEqual(forkpreview.scan(root)["verdict"],
                                 "NO-PREVIEW")

    def test_non_string_script_values_are_dropped_but_strings_kept(self):
        root = self.make_tree({"package.json": json.dumps(
            {"scripts": {"build": 1, "postinstall": "node setup.js"}})})
        self.assertEqual(forkpreview.read_package_scripts(root),
                         {"postinstall": "node setup.js"})

    def test_malformed_vercel_json_does_not_crash(self):
        for label, content in (("syntax", "{oops"),
                               ("list", "[1, 2]"),
                               ("string", '"x"'),
                               ("bad utf8", b"\xff\xfe"),
                               ("empty", "")):
            with self.subTest(case=label):
                root = self.make_tree({"vercel.json": content})
                r = forkpreview.scan(root)
                self.assertEqual(r["platforms"], ["vercel"])
                self.assertEqual(r["commands"], [])
                self.assertEqual(r["verdict"], "REVIEW")

    def test_vercel_env_with_wrong_shapes_is_ignored(self):
        for env in ([], "x", None, 5):
            with self.subTest(env=env):
                root = self.make_tree(
                    {"vercel.json": json.dumps({"env": env, "build": env})})
                self.assertEqual(forkpreview.scan(root)["env"], [])

    def test_garbage_netlify_toml_does_not_crash(self):
        text = "this is not toml\n[unterminated\nkey = \n[[[[ = = =\n===\n"
        r = forkpreview.scan(self.make_tree({"netlify.toml": text}))
        self.assertEqual(r["platforms"], ["netlify"])
        self.assertEqual(r["commands"], [])
        self.assertEqual(r["verdict"], "REVIEW")

    def test_unterminated_triple_quote_does_not_crash(self):
        text = '[build]\ncommand = """\nnpm run build\n'
        parsed = forkpreview.parse_netlify_toml(text)
        self.assertEqual(len(parsed["commands"]), 1)

    def test_cli_survives_malformed_files(self):
        root = self.make_tree({"package.json": "{not json",
                               "vercel.json": "{oops",
                               "netlify.toml": "[[[[",
                               "src/a.js": b"\xff\xfe process.env.OK_NAME"})
        for argv in ([root], [root, "--json"], [root, "--quiet"]):
            with self.subTest(argv=argv[1:]):
                code, out, err = self.run_main(*argv)
                self.assertEqual(code, 1)
                self.assertEqual(err, "")
                self.assertTrue(out.strip())


# Repo hygiene


class HygieneTests(unittest.TestCase):
    def test_no_em_dashes_in_source_tests_or_fixtures(self):
        paths = [SCRIPT, os.path.abspath(__file__)]
        for dirpath, _, filenames in os.walk(FIXTURES):
            paths.extend(os.path.join(dirpath, f) for f in filenames)
        for path in paths:
            with self.subTest(path=os.path.relpath(path, REPO_ROOT)):
                with open(path, "r", encoding="utf-8") as fh:
                    self.assertNotIn(EM_DASH, fh.read())


if __name__ == "__main__":
    unittest.main()
