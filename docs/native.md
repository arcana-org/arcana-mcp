# Running a jail test through Arcana

Use an Arcana Console and Agent that support the `run-test-profile` job. The host administrator enables Developer Mode and installs the selected profile and its Kyua case. A running jail and an Arcana identity authorized for that host and jail are required. See [the upstream installation and verification instructions](https://github.com/arcana-org/arcana/blob/main/docs/TEST-PROFILES.md).

Configure the MCP adapter for the exact host and full jail name as described in the [README](../README.md). Call `get_host_capabilities`, submit the profile once with `run_test_profile`, and poll the returned ID with `get_test_job`. Verify the reported case outcome.
