# Contributing to NetBlock

Start with a fresh checkout and a disposable Python 3.12 or 3.13 virtual environment. Use a separate machine or VM for service tests. Keep your existing installation, DNS settings and trust store separate.

## Run the checks

Activate the virtual environment, then install the same dependencies as CI.

```sh
python -m pip install -r requirements.lock pytest ruff pip-audit pyyaml
python -m pip check
python -m ruff check .
python -m unittest discover -s tests
python -m pip_audit -r requirements.lock --strict
```

Leave `NETBLOCK_ONLINE` unset or set it to `0`. Tests use synthetic fixtures and can open temporary local listeners. Package installation and the dependency audit need internet access. CI runs the checks on Linux and Windows using `scripts/check.sh`.

## Open a pull request

- Explain the behavior you changed and include a reproducible test where practical. Use reserved example domains and artificial device identifiers.
- Describe any changes to stored data, network access, firewall rules or permissions. Keep `config.defaults.json` and the Python defaults in sync.
- Check the staged diff. Exclude personal settings, logs, network captures, device inventories, certificates, keys and downloaded lists.
- Report sensitive issues through the [security policy](SECURITY.md#reporting). Keep private details out of public issues, screenshots and test fixtures.
