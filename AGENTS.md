# Working on source-coop-cli

How this CLI behaves, so every command behaves the same way. Each rule names the code that already does it: use that rather than writing your own. `resource_commands_follow_the_cli_conventions` in `src/main.rs` checks the parts that can be checked mechanically.

## Keep the README in sync

`README.md` is the user guide, and it must describe the CLI as it is. Any change to what a user can see or do updates it **in the same commit**:

- **Commands and flags:** new ones get an example. Changed or removed ones are changed or removed there too.
- **Behaviour:** prompts, keys, output formats and defaults.
- **Files and environment variables** it reads or writes.
- **Code examples:** a comment goes on its own line above the command it explains, with a blank line between commands, never after the command on the same line. Trailing comments make long lines that scroll sideways on the docs site and on phones. The same goes for the `bash` blocks in PR descriptions.
- **The docs site is the README.** `docs/site/build.py` turns it into the site at <https://cli.source.coop/>, one page for each `##` section, so a new `##` heading is a new page. A `<!-- group: NAME -->` line (GitHub doesn't show it) starts a group of sections, listed under NAME in the site's sidebar and the README's contents: put a new section in the group a reader would look in, and add it to the contents list. The team's own workflows, preview builds and setup for whoever runs the sign-in server, are in CONTRIBUTING.md, not the README. Each published release publishes it as that version and, for the newest stable release, as `latest/`. Build it locally with `uv run --with markdown-it-py --with pygments python docs/site/build.py --out target/site`.
- **Demos:** the README embeds recordings from `docs/demos/`, made by `docs/recorder/guide.py`. When a change alters what one shows, update its script and re-record it (`docs/recorder/README.md` says how).

Before committing, read the README sections your change touches and fix anything now untrue, including text written before your change. The README isn't a changelog: describe how the CLI works now, not what changed. `every_command_is_in_the_readme` in `src/main.rs` fails if a command is missing from it, but it can't tell whether the description is right. That part is on you.

## Help is the agents' documentation

Agents learn the CLI from `--help`, which always matches the installed version, so it has to stand on its own:

- **Every command and argument has a help line.** `every_command_and_argument_has_help` checks this.
- **Commands that change things show an example** in `after_help`, using `--json` and, where it applies, `-F -`. `help_examples_parse` checks that every example still parses.
- **Extra help text goes through `style::help`** (`style::examples` for examples), so its headings look like clap's. `help_headings_are_styled_like_clap_s` checks this.
- **`FOR_SCRIPTS` in `src/main.rs`** (the end of `source-coop --help`) sums up `--json`, prompts and exit codes. Keep it in step with the README and the JSON rules below.
- **No separate agent guide.** Help is the reference and the README is the guide. A skill or `llms.txt` should say when to use the CLI and point to `--help`, not copy flags. This file is for contributors: agents that only use the CLI never see it.

## Commands

- **One shape per resource.** A resource (`product`, `member`, and later accounts) has `list`, `view`, `create`, `edit` and `delete` under one noun. Name records as `ACCOUNT/PRODUCT`. Where another verb is what people say, use it and keep the standard one as a hidden alias: `member invite` (`create`) and `member revoke` (`delete`).
- **Signing in lives under `auth`:** `auth login | status | logout | token`. `creds` stays top-level because people's AWS configs run `credential_process = source-coop creds`.
- **Renaming a command keeps the old name working** as a hidden command that runs the same code (`#[command(hide = true)]`, like top-level `login`). Scripts, docs and habits use the old name. The README shows only the new one, with a note that the old still works.
- **`-i` wherever a record is named or listed** (everything but `create`, which prompts anyway). It opens the picker, or the record's screen when the record is named. With a name omitted, it picks one first. The test checks this.
- **`--json` on every read** (`list`, `view`), carrying the whole record. The test checks this. Writes take `--json` too.
- **Environments come from `--proxy-url` / `SOURCE_PROXY_URL`**, via `cache::env`. Every cached slot (login session, role credentials) is per environment. Production keeps the bare names so logins survive upgrades.

## Input

- **Precedence:** flags win over `-F/--from-file PATH` (`-` for stdin), which wins over prompts.
- **Prompt only when someone is there to answer:** `prompt::tty()` returns None without a terminal on stdin and stderr, or with `SOURCE_PROMPT_DISABLED` set. Then send what was given and let the API say what's missing. `delete` needs `--yes`.
- **The API is the only judge.** Don't validate locally. Show its field errors and ask again for just those fields (`prompt::send_until_accepted`: give it a `Question` for each field a person can answer again). The one exception mirrors a server rule only to choose what to offer (`creatable_accounts`).
- **Defaults match the web UI's form**, for example a title made from the ID, and only the data connections and visibilities that are actually allowed.

## Prompts and interactive flows

Everything goes through the `Prompter` trait (`src/prompt.rs`), so tests can script it.

- **Sign in first.** Any create, edit or delete that prompts calls `client.check_signed_in()` before its first question, so nobody fills in a form only to be refused.
- **Questions are steps you can go back through.** ↑ (or ← at the start of a line) in text, and ← in a list, returns to the question before, starting from the answer given there; later answers are kept. Use the `*_or_back` methods, and model new flows on `ask_create`'s `Step`/`Next` loop. Fields answered by a flag, file or draft are skipped in both directions.
- **Review before creating.** Once a flow has asked anything, show what it will send and ask to confirm (`confirm_or_back`, `review_lines`). ← goes back from there too.
- **Typed confirmation before anything irreversible:** `prompt::confirm_by_name`.
- **Backing out:**
  - Esc (or `q` on a choice) is `prompt::CANCELLED`: nothing is changed.
  - Ctrl+C is `prompt::INTERRUPTED`, exit 130.
  - Neither prints "Error:". Report every error through `prompt::report` / `fail()` in `main.rs`, never with `eprintln!("Error: …")`.
- **Keep answers when a send fails.** Prompted sends go through `draft::Draft`: `resume()` before asking, `finish()` with the result. Drafts live in the OS state dir, not the cache.

## The `-i` picker

`src/picker.rs`, driven through `Prompter::browse` / `keypress`.

- **Keys:** ↑/↓ (`k`/`j`), PgUp/PgDn and Home/End move. → or Enter opens. ← or Esc (`h`/`q`) goes back, and quits from the top. `/` filters, and searches the server where the listing supports it. `b` opens the record in the browser.
- **Changing things only from a record's screen.** `e` and `d` (edit, delete) work after opening a record, not from the list, so you see the whole record first. Shortcuts run the commands' own code (`act`), never a second implementation.
- **Lists page themselves** as you near the end (`Action::More`). There's no "Load more…" entry.
- **Full screen:** `-i` runs on the alternate screen (`picker::FullScreen`) and restores the terminal however it ends. Outcomes appear as notices on the redrawn screen, not printed and then wiped.

## Output

- **Data on stdout, messages on stderr**, so `url=$(source-coop product create …)` works.
- **For people on a terminal, for scripts when piped.**
  - On a terminal, lists stream through the pager (`SOURCE_PAGER`, `PAGER`, then `less -FRX`; `--no-pager` turns it off).
  - Piped output and `--json` are for scripts: keep them stable.
- **Color only through `src/style.rs`** (`style::wanted`, `on_stderr`, `paint`, `id`): only on a terminal, and as `console` decides (never with `NO_COLOR` or `CLICOLOR=0`). Don't check the environment yourself. IDs are gray.
- **Show chosen fields, not every stored attribute.** Records carry internal leftovers; `data_mode` was one. Human output lists chosen fields with labels (`product_lines`). `--json` carries everything.

### JSON output

Scripts and AI agents use the CLI through `--json`, so it is a contract, not a second layout.

- **Every command that reports information takes `--json`:** reads, writes (the resulting record), `auth status`. Exceptions, which already print machine output or none of their own: `creds` (`--format`), `exec` (its command's output), `auth token` (a bare token), `auth login` (a browser sign-in; `auth status --json` reports the result), `api` (the API's response), `completions` (a shell script) and `-i` modes (interactive; `list --json` is their counterpart).
- **One JSON document on stdout and nothing else there.** Progress and notes go to stderr. No color, no padding, no pager.
- **Field names are the API's** (`account_id`, `created_at` in RFC 3339), plus derived fields only where they spare scripts work (`"expired": true`). Never human renderings like "3 years ago".
- **Adding fields is fine. Renaming or removing one is a breaking change.** Human output may change freely.
- **Print through `output::json`.** Don't hand-roll `serde_json` printing in a command.
- **Errors under `--json` are JSON too**, on stderr: `{"error": {"code", "message", "status"?, "field_errors"?, "type"?, "request_id"?}}`. `fail(e, json)` in `main.rs` does it, using `failure::classify`. A command passes whether `--json` was asked for.
- **The API answers errors as RFC 9457 problems** (`application/problem+json`). `ApiError::from_response` in `src/api.rs` is the one place that reads them: it keeps `code`, `status`, `type` and `request_id`, and turns `errors` (JSON Pointers into the body, or query parameters) into dotted `field_errors`, which the prompts and `--json` use. Read problems only through it. The `--json` error shape is the CLI's own contract and stays as it is; don't replace it with the API's problem.
- **Exit codes mean the same everywhere** (`failure::Failure::exit_code`):

  | Code | Meaning |
  |------|---------|
  | 0 | Success |
  | 1 | Any other failure, including cancelling a prompt |
  | 2 | Bad command-line usage (clap) |
  | 3 | The API rejected the input (400, 409, 422): fix the named fields and retry |
  | 4 | Not signed in, or not allowed (401, 403) |
  | 5 | Not found (404) |
  | 130 | Interrupted (Ctrl+C) |

## Stored data

- Don't break a stored format (cache entries, sessions, drafts) without a way to read the old one.
- Secrets in files are created `0600` (`cache::write_file`). The login session's refresh token stays in the keyring.

## Testing

- **Before pushing:** `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo test --features staging`, and `check_stub.py` if the CLI sends or reads something new (see *Expectations of the upstream APIs*).
- **Interactive flows** are tested with the scripted prompter (`prompt::scripted::Script`) against `api_server()`, which mocks `/whoami`. Check the full `asked` list, so a new or reordered question shows up in review.
- **Never touch the real macOS keychain**, in tests or manual runs: a new build makes macOS ask for your password. Use made-up role names, a temp `HOME`, or a local stub API.
- **Never run a pager under a pty** unless it exits on its own (`PAGER='head -5'`) or with `--no-pager`, or the run hangs.

## Expectations of the upstream APIs

The CLI's tests mock source.coop and data.source.coop with hand-written responses, so they pass even when the real API has moved. The stub (`docs/recorder/stub.py`) is the one place those expectations are checked against a real spec, by `docs/recorder/check_stub.py`.

- **Any change that makes the CLI send or read something new** (an endpoint, a query parameter, a response field, a status code, a problem type) updates the stub and `fixtures.json` in the same PR, and adds a request to `requests()` in `check_stub.py`, so the expectation is checked against the OpenAPI spec.
- **Run it before pushing.** CI runs it only on PRs that touch `docs/recorder/`, so a CLI change that forgets the stub is not caught there: `uv run --with jsonschema python docs/recorder/check_stub.py`. To check a preview or production instead of staging, pass its spec URL, or run the *Demo stub* workflow by hand with the `spec` input.
- **data.source.coop** (the S3 and STS side, used by `sts.rs` and the `s3_*` fields) has no spec to check against. Its contract test, `tests/test_contract.py` in [source-cooperative/data.source.coop](https://github.com/source-cooperative/data.source.coop), covers what the proxy reads from source.coop, not what the CLI reads from the proxy. Name any new proxy behaviour the CLI relies on in the PR, under *Follow-ups elsewhere*.
- A field the CLI reads that the spec doesn't declare is an upstream gap: say so in the PR rather than relying on it.

## Git

- Squash-merge with the PR title; release-please reads it.
- Use `--force-with-lease` pinned to the expected commit only for rebases. Otherwise push plainly.
- Read a pushed commit's hash from the push output before reporting it.

## Pull request descriptions

A reviewer should see what a change is like to use without building it. A PR that changes what a user can see or do has these sections, in this order. Leave out the ones with nothing to say.

1. **A paragraph on what users can now do**, then the commands as a `bash` block of examples, one per command or flag, with a comment where it isn't obvious.
2. **How it behaves:** prompts and their order, confirmations, what `--json` prints, exit codes, and anything a script relies on.
3. **Demos:** one recording for each command or flow in the change (below).
4. **Docs changes:** what changed in the guide, with a link to each changed page on the PR's docs preview (below).
5. **Not in this PR:** what was deliberately left out, why, and when it would be worth adding.
6. **Follow-ups elsewhere**, such as source.coop server changes the CLI works around. Name the file and the problem.
7. **Testing:** the commands run and how many tests were added, and what wasn't tried, such as a real or staging API. Say it plainly.

### Demos

Record with `docs/recorder/`: `docs/recorder/README.md` says how to write a demo, record it and get it into the PR.

- **Write the demo script for your change:** one per PR, in `docs/recorder/scripts/` (git ignores it). You know what your change does, so script that. The only kept script is the README's, `docs/recorder/guide.py`: re-record the demos your change affects, but don't add PR demos to it. Grow `docs/recorder/stub.py` and `docs/recorder/fixtures.json` with what your demos need, and commit those.
- **One demo per command or flow,** each with a bold title. Show the interactive paths: prompts, ← back, the review, and `-i` screens with their keys. Show the failure paths too: a refusal, a typed confirmation typed wrong, and an exit code (`; echo "exit $?"`). Pipe `--json` through `jq -c` to keep it short.
- **Attach each as an SVG.** Paste what `record.py` prints into the description and create or edit the PR with `--attach` for each SVG: `gh` uploads them and points the markdown at the uploads. `docs/recorder/README.md` has the command. Use the SVGs `record.py` writes, not svg-term's own: GitHub's CSP stops those animating when opened directly. Don't commit them, and don't host them elsewhere. The README's demos, in `docs/demos/`, are the only SVGs committed.
- **Say in the PR that the demos run against the stub.** `record.py` draws the stub's URLs as production's (`source.coop`, `data.source.coop`) and the throwaway `HOME` as `~`, so the records in them could be mistaken for real ones.
- **Attachments are public:** this repository is public, and so are its PRs. Record only the stub's made-up data, never a real account or token.
- **Recording is a review pass.** An awkward message, or a screen titled wrongly, is a bug: fix it in the PR and re-record. Check what each recording shows, not only that it finished.

### Docs previews

A PR that changes `README.md` or `docs/` gets a preview of the docs site at `https://cli.source.coop/pr-preview/pr-N/`, where N is the PR's number. The *Docs* workflow builds it and comments the link on the PR, and the preview is removed when the PR closes. PRs from forks get a build check only.

- **Call out the docs changes** in the description: say what changed and link each changed page on the preview, such as `…/pr-preview/pr-N/products/#create`. A page is its `##` section's anchor; an anchor inside it follows `#`.
- **Look at the preview before asking for review.** A broken link, a demo that doesn't load, or a page split wrongly by a new `##` heading is a bug in the PR.

### The stub server

`docs/recorder/stub.py` stands in for the source.coop API when recording, serving the made-up records in `docs/recorder/fixtures.json`. `docs/recorder/README.md` explains how it runs. It isn't for tests, which mock the API with `wiremock`. When a demo needs more of it:

- **Never point a demo at a real environment instead.** Every session runs with `SOURCE_TOKEN=demo`, a throwaway `HOME` and `SOURCE_PROXY_URL` set to the stub, which gives it an environment of its own, so it can't read or remove a real login. Keep it that way, and leave sign-in out of demos: a saved session still lands in the OS keyring, under the stub's environment.
- **Keep fixtures obviously fake,** under `demo-user` and its organization `demo-org`. Add the records a new demo needs there.
- **Add endpoints as demos need them.** Anything else gets a 404 saying `The demo stub has no METHOD PATH`, so a missing endpoint is plain from the recording. Add a branch to `handle()` for each new path.
- **Match the API's shapes, not the CLI's guesses.** Take paths, bodies, status codes and response shapes from the OpenAPI spec (`https://staging.source.coop/api/openapi`) or source.coop's `src/app/api/v1` routes. `docs/recorder/check_stub.py` checks the stub's answers against that spec, and CI runs it on PRs that change `docs/recorder/`: give each new route a request in its `requests()`, so it's checked too. Listings come in pages (`{"items", "next_cursor"}`): products, data connections, memberships, service accounts, trusts and API keys. A stub that answers in a shape the API doesn't use makes the demo show behaviour real users never see, and hides the CLI bugs a demo should catch.
- **It checks almost nothing.** It answers errors as the API does, as RFC 9457 problems (`application/problem+json`, made by `error()`, with field errors as JSON Pointers), and only where a demo shows a refusal, such as a 409 for an ID that's taken or a key revoked twice. Add those per demo rather than reimplementing the API's rules.
