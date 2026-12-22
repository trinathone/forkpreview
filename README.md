# forkpreview

Audit a repo for fork-PR preview build exposure. Single-file stdlib Python, read-only, no network. It never reads `.env` values and never prints a secret value, only names.

## The pain

On Dec 18-19, 2026, one account stole secrets from 9 projects by opening fork pull requests. 7 of the 9 were Vercel/Netlify preview builds: Supabase (x5), Excalidraw, tRPC, MUI, Chakra UI, nodejs.org and Strapi.

How it worked:

- The fork PR changed the build command.
- The preview build ran within seconds, with the project's env vars available.
- The payload sent the environment to ntfy.sh.
- In the Supabase case, the authorize workflow ran after the build.

Source read for this build: the SafeDep write-up, https://safedep.io/blog/fork-pull-request-secret-theft

The gap: zizmor, poutine and Gato-X cover GitHub Actions. Nothing audits the preview-build surface from the repo itself. forkpreview does that half.

## Demo

```
python3 forkpreview.py fixtures/vercel-exposed
```

```
forkpreview 0.1.0: fixtures/vercel-exposed
Platforms: vercel
Build commands:
  vercel.json buildCommand: npm run build
    -> build: node scripts/build.js && next build
    -> file: scripts/build.js
Env names: 3 (2 secret-looking, 0 behind public prefix and secret-looking, 1 public, 0 other)
Code files scanned: 3
Findings:
  [HIGH] FORK-BUILD-COMMAND: Preview build or install command is defined in repo files a fork can edit.
      vercel.json buildCommand: npm run build
        -> build: node scripts/build.js && next build
        -> file: scripts/build.js
  [HIGH] INSTALL-HOOK: Install-time scripts run during the preview install.
      package.json scripts.postinstall: node scripts/setup.js
  [HIGH] SECRET-ENV: Secret-looking env names are reachable by the build.
      DATABASE_URL (src/db.ts)
      SUPABASE_SERVICE_ROLE_KEY (src/db.ts)
  [MEDIUM] NO-APPROVAL-EVIDENCE: Preview platform present (vercel). The repo cannot prove fork-build approval is on; verify the dashboard setting.
Verdict: EXPOSED
```

Exit code: 1.

## What it checks

Five findings, only raised when a preview platform config is present:

| Rule | Severity | Meaning |
|---|---|---|
| PUBLIC-SECRET | CRITICAL | A secret-looking name sits behind a public prefix (`NEXT_PUBLIC_`, `VITE_`, `PUBLIC_`, `REACT_APP_`, `EXPO_PUBLIC_`, `NUXT_PUBLIC_`, `GATSBY_`), so it ships to the browser. |
| FORK-BUILD-COMMAND | HIGH | A preview build or install command is defined in repo files, which a fork can edit. The resolved command chain is shown. |
| INSTALL-HOOK | HIGH | `preinstall`, `install`, `postinstall` or `prepare` exists in `package.json` and runs during the preview install. |
| SECRET-ENV | HIGH | Secret-looking env names are reachable by the build. Names only. |
| NO-APPROVAL-EVIDENCE | MEDIUM | A preview platform is present and the repo cannot prove fork-build approval is on. Verify the dashboard setting. |

Files it reads:

- `vercel.json`: `buildCommand`, `installCommand`, and env keys from `env` and `build.env`.
- `netlify.toml`: `[build]` command, `[context.*]` commands, `environment` table keys, and plugin package names.
- `package.json`: scripts. If a platform is present with no explicit command, `npm run build` is assumed when a `build` script exists.
- Env names from code references (`process.env.X`, `process.env["X"]`, `import.meta.env.X`, `Deno.env.get`, `os.environ`, `os.getenv`) and from `.env.example`, `.env.sample`, `.env.template`, `.env.dist`, `env.example`. Only names are kept. Plain `.env` files are never opened.

Command chain tracing:

- `npm`/`pnpm`/`yarn`/`bun run X` is followed into the `package.json` script body, including `preX` and `postX` hooks.
- `node`, `bash`, `sh`, `zsh`, `python`, `deno`, `tsx` and `ts-node` calls, and direct `./script.sh` style paths, are listed as `file:` steps. A path missing from the repo is marked `(not found in repo)`.
- Commands are split on `&&`, `||`, `;`, `|` and newlines. Depth is capped at 6.

## Usage

```
python3 forkpreview.py [path] [--json] [--quiet]
```

`path` defaults to `.`. `--json` prints the full result as JSON. `--quiet` prints only the finding rules and the verdict.

Install by copying the one file. Python 3, standard library only.

### Verdicts

| Verdict | Meaning |
|---|---|
| EXPOSED | At least one CRITICAL or HIGH finding. |
| REVIEW | Only MEDIUM findings. |
| CLEAN | A build script exists, no platform config is present, and no findings were raised. A platform config always raises at least NO-APPROVAL-EVIDENCE, so it never reads CLEAN. |
| NO-PREVIEW | No `vercel.json` or `netlify.toml`, and no build or install script in `package.json`. |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | CLEAN or NO-PREVIEW |
| 1 | EXPOSED or REVIEW |
| 2 | Usage error, such as a path that is not a directory |

## Tests

```
python3 -m unittest discover -s tests
```

129 tests.

## Honest limits

- The repo cannot prove fork-build approval is on in the Vercel/Netlify dashboard. That is why NO-APPROVAL-EVIDENCE exists. Verify the dashboard setting.
- No platform config in the repo (NO-PREVIEW or CLEAN) does not prove no preview builds happen. The platform may be configured entirely in the dashboard. Other platforms (Cloudflare Pages, Render, Amplify and so on) are not read.
- Env classification is by name pattern only. A secret with an innocent name is missed. A public key with a scary name may flag. Names with anon, publishable or site-key style markers are treated as benign.
- It lists env names referenced in code and example files, with a capped scan (2000 code files, 256 KB per file). A name only set in the dashboard and read dynamically will not appear.
- Command and script bodies print verbatim, so do not put inline secrets in build commands.
- Chain tracing is static and best-effort. Variables, subshells, makefiles, turbo/nx pipelines and other task runners are not traced. A repeated script is traced once.
- It does not check GitHub Actions workflows. Use zizmor or poutine for that half.

## License

MIT
