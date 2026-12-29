# Contributing to NetBlock

Help improve DNS filtering, the dashboard or the Windows and Linux setup guides. [Check existing issues](https://github.com/Kswami3/netblock/issues) for related work. If a domain is handled incorrectly, [report the behavior](https://github.com/Kswami3/netblock/issues/new) with a small synthetic example, the platform, the NetBlock revision and the result you expected.

## Start with a small change

Start from a fresh clone of your fork and a disposable Python 3.12 or 3.13 virtual environment. Use a terminal without `NETBLOCK_*` overrides from an existing installation. Use a separate machine or VM for service tests. Keep your existing installation, DNS settings and trust store separate.

You can test changes to [built-in list handling](scripts/export_builtin.py) using only the Python standard library. Run this from the repository root without starting a DNS server or installing certificates.

```sh
python -m unittest discover -s tests -p test_export_builtin.py -v
```

For a change to [defaults](netblock/config.py), keep [config.defaults.json](config.defaults.json) in sync and run `python -m unittest discover -s tests -p test_public_defaults.py -v` after installing the dependencies below.

If your change concerns a blocklist file format or comparing list revisions, see the separate [NetBlock Validator contributor guide](https://github.com/Kswami3/netblock-validator/blob/main/CONTRIBUTING.md).

## Run the checks

Activate the virtual environment, then install the same dependencies as CI.

```sh
python -m pip install -r requirements.lock pytest ruff pip-audit pyyaml
python -m pip check
python -m ruff check .
python -m unittest discover -s tests
python -m pip_audit -r requirements.lock --strict
```

Set `NETBLOCK_ONLINE` to `0` for offline tests. Tests use synthetic fixtures and can open temporary local listeners. Package installation and the dependency audit need internet access. [CI on Linux and Windows](https://github.com/Kswami3/netblock/actions/workflows/checks.yml) runs `scripts/check.sh`. A separate [list check](README.md#built-in-dns-list-checks) compares the bundled domains against the base revision.

## Open a pull request

- Open a focused pull request against `main`. Link the relevant issue, explain what changed, and list the checks you ran and any you could not run.
- Include a reproducible test where practical. Use reserved example domains and artificial device identifiers.
- Describe any changes to stored data, network access, firewall rules or permissions. Keep `config.defaults.json` and the Python defaults in sync.
- Check the staged diff. Exclude personal settings, logs, network captures, device inventories, certificates, keys and downloaded lists.
- Report sensitive issues through the [security policy](SECURITY.md#reporting). Keep private details out of public issues, screenshots and test fixtures.
