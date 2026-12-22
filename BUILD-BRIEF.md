# forkpreview build brief (Dec 19, 2026)
Pain: Dec 18-19, 2026 one account stole secrets from 9 projects by opening fork PRs.
7 were Vercel/Netlify preview builds (Supabase x5, Excalidraw, tRPC, MUI, Chakra UI,
nodejs.org, Strapi): fork PR changes build command, preview builds in seconds with
project env vars, payload sends env to ntfy.sh. Supabase authorize workflow ran after
the build. Source: safedep.io blog fork-pull-request-secret-theft (read in full).
Gap: zizmor/poutine/Gato-X cover Actions; nothing audits preview-build surface from repo.
Tool: single-file stdlib Python CLI forkpreview.py, read-only.
Scan a repo dir (default .):
- Platforms: vercel.json (buildCommand/installCommand/framework/env keys),
  netlify.toml ([build] command, [context.*] command, [build.environment] keys, plugins),
  package.json scripts (build, preinstall, install, postinstall, prepare, prebuild).
- Trace build command: npm/pnpm/yarn/bun run X -> package.json script; node/bash/sh script path.
- Env surface: process.env.NAME, import.meta.env.NAME, Deno.env.get, os.environ in code files
  (cap scan), .env.example/.env.sample names, platform config env keys. Never read .env values;
  only names from example files and code references.
- Classify secret-looking names (KEY|TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE|DATABASE_URL|DSN|
  SERVICE_ROLE|CREDENTIAL|AUTH) vs public prefixes (NEXT_PUBLIC_, VITE_, PUBLIC_, REACT_APP_, EXPO_PUBLIC_).
Findings (rule, severity):
- FORK-BUILD-COMMAND HIGH: preview build/install command defined in repo files (fork-editable),
  show resolved command chain.
- INSTALL-HOOK HIGH: preinstall/postinstall/prepare script present (runs during preview install).
- SECRET-ENV HIGH: secret-looking env names reachable by build (list names only).
- PUBLIC-SECRET CRITICAL: secret-looking name behind a public prefix (shipped to browser).
- NO-APPROVAL-EVIDENCE MEDIUM: preview platform present; repo cannot prove fork-build
  approval is on; message says verify dashboard setting (honest limit).
Verdict: EXPOSED (any CRITICAL/HIGH), REVIEW (only MEDIUM), NO-PREVIEW (no platform config
and no build script), CLEAN otherwise. Exit 0 clean/no-preview, 1 exposed/review, 2 usage error.
Flags: --json, --quiet, --strict (MEDIUM also fails... default review already exit1; strict makes
NO-PREVIEW with build script a finding). Keep simple: --json --quiet only plus path arg.
No em dashes anywhere. No network. No secret values ever printed.
Fixtures under fixtures/: vercel-exposed, netlify-exposed, public-secret, clean-static.
Tests: unittest, build fixture trees in temp dirs or use fixtures/.
README: pain first with Dec 18-19 evidence, demo output byte-identical to live run, limits honest.
