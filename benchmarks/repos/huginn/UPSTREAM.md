# huginn — vendored target repo

Source: https://github.com/huginn/huginn
Pinned commit: `2b1eb20cb657b86ca52378c75fc4176a3815c524` (2026-10-26)
Licence: MIT, see `repo/LICENSE`
Language/toolchain: Ruby on Rails (see `repo/Gemfile`)

## Why this repo

It adds Ruby, which no other target covers. It also carries the widest set of
places to plant a vulnerability. User configured agents evaluate supplied
templates, call out to supplied URLs, and run on a schedule.

## Modifications vs upstream

None. The tree is upstream at the pinned commit with `.git/` removed. That
matches how the other base repos are stored, as plain trees rather than
submodules.
