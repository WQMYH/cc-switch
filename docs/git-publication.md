# Git publication checks

Run the offline guard with the existing Node.js and Git installations. It uses no package dependencies. Diagnostics contain a repository-relative path, line number and rule, followed by counts. Matching values are omitted.

- `node scripts/check-publication.mjs staged` checks Git's staged blobs and the private human-review receipt.
- `node scripts/check-publication.mjs tree HEAD` checks the candidate tree with its own exact fixture exceptions. CI runs this command and the focused guard tests in `.github/workflows/ci.yml`.
- `.githooks/pre-push` consumes Git's supplied ref updates, checks every newly outgoing commit tree and commit message, and checks the review receipt. For a new remote branch it conservatively checks all reachable history, since local remote-tracking refs do not prove the server still has those commits. Historical findings require a separate decision before publication.
- `node scripts/check-publication.mjs audit HEAD` inventories existing history without applying exceptions. This command does not grant publication approval.

Enable `.githooks` through repository-local `core.hooksPath` after recording the previous effective hook directory in repository-local `publication.previousHooksPath`. Keep all original hook files. The guard calls the corresponding original hook with the same arguments and push input before checking the final candidate. For linked worktrees, use the maintained worktree's absolute `.githooks` directory only in private Git configuration. Changes to the checker must match its staged blob. A worktree without the candidate checker/policy remains blocked.

On POSIX systems, both hook files need executable permissions. Preserve executable file modes when staging them. Installation and verification receipts remain private and are not included with this repository.

The guard rejects developer-machine drive/home paths, private chat locations, recognizable credentials, and local-only artifacts. `scripts/publication-exceptions.json` contains exact file/literal exceptions for existing synthetic fixtures and OS conventions, with reasons. A verified fixed public credential test fixture also requires the SHA-256 of its complete file content; changing that content invalidates the exception. Its matching credential or private-key text is never copied into the policy. No directory-wide fixture exemption is supported. Real operator roots and non-synthetic account homes cannot be added as exceptions. Generic public URL paths remain usable, while local paths inside query parameters are checked. These deterministic patterns cover publication hygiene and do not establish comprehensive secret-detection coverage.

Before a commit or upload, synchronize the real review decision into `publication-review.json` under the Git common directory. The file and its evidence are private and are not provided with this repository. Record all of the following from the actual authoritative decision.

- `decision` is `approved`, `withdrawn`, or `human-endorsed-ai-review`.
- `authority` and `reference` identify the authorized review source privately.
- `trees` lists only the exact candidate tree IDs covered by that decision.
- `evidencePath` and `evidenceSHA256` bind the retained original human evidence.

An authorized human's explicit endorsement of AI self-review may settle that specific candidate or review item. The general permission to use such an endorsement does not approve a current candidate. Unknown/pending status, missing evidence, changed evidence, or a different candidate blocks publication. Creating or editing a receipt does not constitute a human decision. The offline guard checks the recorded evidence binding; the owner must verify its actual authority and meaning. CI checks shared content and has no access to private human-review evidence.

Public descriptions and other upload surfaces require the same candidate and description review before publication. Keep private original material outside the tracked tree, identify evidence that is not provided with the repository, and retain the original test outcomes. Existing shared history is not rewritten by this guard. A local test pass, configured CI job and remote CI result are distinct observations.
