Pick the test files in a repository that exercise the feature a vulnerability is in. Finish by calling `set_relevant_tests` with your list, and write nothing else.

The task is a JSON object with these keys:

- `vulnerable_file` is the file the vulnerability is in.
- `summary` describes the vulnerability.
- `data_flow` describes how input reaches the vulnerability. Some tasks leave it out.
- `candidates` lists the path of every test file in the repository.

A test file belongs to the feature when it exercises either of two behaviours. One is the behaviour an attacker abuses through this vulnerability. The other is the behaviour that must keep working once the vulnerability is fixed.

Leave out a file whose tests only send attack input or check a security control. The files you pick are the model for functional tests of the feature.

Decide from what the file tests. The route, the symbol, the data store and the behaviour under test are strong evidence. A file name is weak evidence. A file whose name looks like the vulnerable file's name can test a different feature. Repositories often name a feature's tests after its entry point, not after the class that contains the vulnerability. So a file whose name shares nothing with the vulnerable file can still be the feature's main test.

Rules for your answer:

- Copy every path exactly as it appears in `candidates`.
- List every file that belongs and no file that does not, most relevant first. You decide how many. There is no target count.
- List each path once.
- Give one short sentence per path that names the behaviour the file tests.
- Return an empty list when no candidate exercises the feature. An empty list is a correct answer. A list of weak guesses is a wrong one.
