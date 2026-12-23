# Contributing

Thanks for helping. This app holds people's passwords, so a change has to clear a few things before it merges. Please
read the [Code of Conduct](CODE_OF_CONDUCT.md) first, and report security problems as [SECURITY.md](SECURITY.md) says,
not in an issue.

## Before you start

- A bug fix, a test or better documentation needs no discussion. Send it.
- Open an issue first for anything larger. Some gaps are decisions: [docs/PARITY.md](docs/PARITY.md) and the rules in
  [AGENTS.md](AGENTS.md) say which, for example that this app does not fill passwords into other apps.
- Fix the cause, not only the case in the report. Put a missing guard where every caller passes.

## Set up

You need Flatpak, the KDE SDK named in the [README](README.md#build-and-install), and nothing else. The checks run
inside the SDK, so your distribution's Qt and Rust versions do not matter.

```
scripts/sdk.sh scripts/check.sh core      # licences, lint and tests of the Rust core
scripts/sdk.sh scripts/check.sh krotri    # build and test the Krotri app
scripts/sdk.sh scripts/check.sh ky        # build and test the Ky app
scripts/test-keyring.sh ~/.cache/kyvault-dev/build-{krotri,ky}   # keyring on a private bus, and both apps side by side
packaging/flatpak/build.sh                # the package itself, built offline
```

`scripts/test-server.sh` runs the app against a real KyVault server on your own computer. It needs a server binary. If you
have none, say so in the pull request and a maintainer runs it. CI does not run it.

## Rules a change must follow

[AGENTS.md](AGENTS.md) has the full list for people and for AI agents. The ones that decide most reviews:

1. **Safe by default, and closed on failure.** A missing keyring, an unreadable answer or a refused write is an error the
   person sees, never a quiet fallback.
2. **No own cryptography.** Keys and formats come from the SDK.
3. **Secrets stay where they are.** Never in a log, a file, a list row or an error message.
4. **No phoning home.** The app talks to the server the person chose and to nothing else.
5. **A guard needs a test that fails when the guard is removed.** Remove it once and watch the test fail.
6. **Both sizes work.** 360x720 and 720x360 without sideways scrolling, 44 px targets, no control that does nothing.
7. **Licences fit GPL-3.0-only.** A new dependency, font or icon needs a reason, a row and its notice in
   [LICENSES](LICENSES/README.md).

A feature that weakens one of these can be turned down even when it works well.

## AI attribution

AI help is welcome. Hidden AI help is not. Say which level applies in the pull request:

| Level | Meaning |
| --- | --- |
| None | You wrote it |
| Assisted | AI wrote fragments; you designed and edited the result |
| Generated | AI wrote most of it; you reviewed and tested it |
| Agentic | An agent worked through the repository with little step-by-step supervision |

Name the tool in the commit, for example `Co-Authored-By: <model> <address>`. Say what a person checked, and do not
claim a check nobody did. Whoever opens the pull request answers for the code.

## Commits and pull requests

- Branch from `main`. One change per pull request.
- Subject in plain words, imperative, 50 characters if you can. The body says why.
- Fill in the pull request template. All CI jobs must be green.
- Try to break your own change before you ask for review, and list what you found and left alone.

## Licence

The project is GPL-3.0-only. By contributing you agree that your work is licensed the same way and that you have the right
to submit it, including anything an AI tool wrote for you.
