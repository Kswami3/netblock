"""Step 1.5: user files under data/user (+ migration), NETBLOCK_HOME, validate_config, the cache-prune guard,
and the CLI/doctor additions."""
import copy
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import os as _os, sys as _sys  # noqa: E401
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  (temp NETBLOCK_USER_DIR: tests never touch the real data/user files)

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from netblock import cli, config, engine, lists  # noqa: E402
from netblock.config import ConfigError, DEFAULTS, USER_FILE_NAMES  # noqa: E402


def write(p, text="x\n"):
    p = pathlib.Path(p)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


class Isolation(unittest.TestCase):
    def test_the_suite_never_points_at_the_real_user_files(self):
        self.assertTrue(config.USER_DIR_OVERRIDDEN)
        self.assertEqual(pathlib.Path(os.environ["NETBLOCK_USER_DIR"]).resolve(), config.USER_DIR)
        real = (config.CODE_ROOT / "data" / "user").resolve()
        self.assertNotEqual(config.USER_DIR.resolve(), real)
        self.assertEqual(lists.ALLOWLIST_FILE, config.ALLOWLIST_FILE)
        self.assertEqual(config.ALLOWLIST_FILE.parent, config.USER_DIR)

    def test_modules_use_the_shared_constants(self):
        from netblock import dns_server
        self.assertEqual(lists.CUSTOM_BLOCK_FILE, config.CUSTOM_BLOCK_FILE)
        self.assertEqual(engine.CUSTOM_FILE, config.CUSTOM_FILTERS_FILE)
        self.assertEqual(dns_server.REWRITES_FILE, config.REWRITES_FILE)
        self.assertEqual({p.name for p in (config.ALLOWLIST_FILE, config.CUSTOM_BLOCK_FILE, config.REWRITES_FILE,
                                           config.CUSTOM_FILTERS_FILE)}, set(USER_FILE_NAMES))


class DefaultLocations(unittest.TestCase):
    """Module-level paths are computed at import: check them in a clean subprocess."""

    def run_py(self, code, **env):
        e = {k: v for k, v in os.environ.items() if k not in ("NETBLOCK_HOME", "NETBLOCK_USER_DIR")}
        e.update(env)
        r = subprocess.run([sys.executable, "-I", "-c", code], cwd=str(ROOT), env=e, capture_output=True, text=True,
                           timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.strip().splitlines()

    def test_default_user_dir_is_data_user(self):
        out = self.run_py("import sys; sys.path.insert(0, %r); from netblock import config as c; "
                          "print(c.USER_DIR == c.DATA_DIR / 'user', c.ALLOWLIST_FILE.parent == c.USER_DIR, "
                          "c.USER_DIR_OVERRIDDEN, c.ROOT == c.CODE_ROOT)" % str(ROOT))
        self.assertEqual(out, ["True True False True"])

    def test_netblock_home_moves_config_data_logs_and_env(self):
        with tempfile.TemporaryDirectory() as d:
            out = self.run_py("import sys; sys.path.insert(0, %r); from netblock import config as c; "
                              "print(c.ROOT); print(c.CONFIG_PATH); print(c.DATA_DIR); print(c.LOG_DIR); "
                              "print(c.SETTINGS_PATH); print(c.ENV_FILE); print(c.USER_DIR); print(c.CODE_ROOT)"
                              % str(ROOT), NETBLOCK_HOME=d)
            home = pathlib.Path(d).resolve()
            self.assertEqual([pathlib.Path(x) for x in out[:7]],
                             [home, home / "config.json", home / "data", home / "logs", home / "data" / "settings.json",
                              home / ".env", home / "data" / "user"])
            self.assertEqual(pathlib.Path(out[7]), ROOT)              # the CODE stays where it is

    def test_user_dir_override(self):
        with tempfile.TemporaryDirectory() as d:
            out = self.run_py("import sys; sys.path.insert(0, %r); from netblock import config as c; "
                              "print(c.USER_DIR); print(c.USER_DIR_OVERRIDDEN)" % str(ROOT), NETBLOCK_USER_DIR=d)
            self.assertEqual(pathlib.Path(out[0]), pathlib.Path(d).resolve())
            self.assertEqual(out[1], "True")


class Migration(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="nb-mig-"))
        self.legacy = self.tmp / "root"
        self.user = self.tmp / "data" / "user"
        self.legacy.mkdir()

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def migrate(self):
        return config.migrate_user_files(legacy_root=self.legacy, user_dir=self.user)

    def test_moves_legacy_files_and_creates_the_rest_empty(self):
        write(self.legacy / "allowlist.txt", "ok.example.com\n")
        write(self.legacy / "rewrites.txt", "nas.home 192.168.1.10\n")
        moved = self.migrate()
        self.assertEqual(sorted(moved), ["allowlist.txt", "rewrites.txt"])
        self.assertFalse((self.legacy / "allowlist.txt").exists())                 # MOVED, not copied
        self.assertEqual((self.user / "allowlist.txt").read_text(), "ok.example.com\n")
        self.assertEqual((self.user / "rewrites.txt").read_text(), "nas.home 192.168.1.10\n")
        for name in USER_FILE_NAMES:                                               # all four exist afterwards
            self.assertTrue((self.user / name).is_file(), name)
        self.assertEqual((self.user / "custom_blocklist.txt").read_text(), "")

    def test_idempotent(self):
        write(self.legacy / "allowlist.txt", "a.example.com\n")
        self.assertEqual(self.migrate(), ["allowlist.txt"])
        self.assertEqual(self.migrate(), [])
        self.assertEqual((self.user / "allowlist.txt").read_text(), "a.example.com\n")

    def test_never_overwrites_an_existing_target_and_keeps_the_legacy_file(self):
        write(self.user / "allowlist.txt", "NEW\n")
        write(self.legacy / "allowlist.txt", "OLD\n")
        with self.assertLogs("netblock.config", "WARNING") as cm:
            self.assertEqual(self.migrate(), [])
        self.assertEqual((self.user / "allowlist.txt").read_text(), "NEW\n")
        self.assertEqual((self.legacy / "allowlist.txt").read_text(), "OLD\n")      # not deleted either
        self.assertTrue(any("allowlist.txt" in m for m in cm.output))
        # the warning is not repeated on every start of the process
        with self.assertNoLogs("netblock.config", "WARNING"):
            self.migrate()

    def test_empty_legacy_twin_is_left_alone_without_noise(self):
        write(self.user / "allowlist.txt", "NEW\n")
        write(self.legacy / "allowlist.txt", "")
        with self.assertNoLogs("netblock.config", "WARNING"):
            self.assertEqual(self.migrate(), [])
        self.assertTrue((self.legacy / "allowlist.txt").exists())

    def test_unwritable_target_folder_logs_and_returns(self):
        write(self.legacy / "allowlist.txt", "a.example.com\n")
        real_mkdir = pathlib.Path.mkdir

        def deny(self_, *a, **k):
            if str(self_) == str(config.pathlib.Path(self.user)):
                raise PermissionError("read-only")
            return real_mkdir(self_, *a, **k)
        with mock.patch.object(pathlib.Path, "mkdir", deny), self.assertLogs("netblock.config", "WARNING"):
            self.assertEqual(self.migrate(), [])
        self.assertTrue((self.legacy / "allowlist.txt").exists())                   # nothing lost

    def _cross_device_move(self):
        """os.replace that fails like a move onto another drive: only legacy -> user. The copy fallback's own
        temp -> target rename happens inside the target folder, where it works."""
        real = os.replace

        def replace(src, dst, *a, **k):
            if str(src).startswith(str(self.legacy)):
                raise OSError("cross-device")
            return real(src, dst, *a, **k)
        return mock.patch.object(config.os, "replace", replace)

    def test_failed_move_falls_back_to_copy_and_never_loses_data(self):
        write(self.legacy / "allowlist.txt", "a.example.com\n")
        with self._cross_device_move():
            self.assertEqual(self.migrate(), ["allowlist.txt"])
        self.assertEqual((self.user / "allowlist.txt").read_text(), "a.example.com\n")
        self.assertFalse((self.legacy / "allowlist.txt").exists())

    def test_copy_fallback_keeps_the_original_when_it_cannot_be_removed(self):
        write(self.legacy / "allowlist.txt", "a.example.com\n")
        with self._cross_device_move(), \
                mock.patch.object(pathlib.Path, "unlink", side_effect=PermissionError("locked")), \
                self.assertLogs("netblock.config", "WARNING"):
            self.migrate()
        self.assertTrue((self.legacy / "allowlist.txt").exists())
        self.assertEqual((self.user / "allowlist.txt").read_text(), "a.example.com\n")

    def test_overridden_user_dir_is_not_filled_from_the_legacy_files(self):
        """With NETBLOCK_USER_DIR set (as in this suite) the real legacy files must never be moved."""
        write(self.legacy / "allowlist.txt", "a.example.com\n")
        with mock.patch.object(config, "USER_DIR_OVERRIDDEN", True), \
                mock.patch.object(config, "USER_DIR", self.user), mock.patch.object(config, "ROOT", self.legacy):
            self.assertEqual(config.migrate_user_files(), [])
        self.assertTrue((self.legacy / "allowlist.txt").exists())
        self.assertTrue((self.user / "allowlist.txt").exists())                     # but the files are created


class Validation(unittest.TestCase):
    def cfg(self, **over):
        c = copy.deepcopy(DEFAULTS)
        for k, v in over.items():
            sec, _, key = k.partition("__")
            c[sec][key] = v
        return c

    def levels(self, cfg):
        return [(lvl, msg) for lvl, msg in config.validate_config(cfg)]

    def test_defaults_are_clean(self):
        self.assertEqual(config.validate_config(copy.deepcopy(DEFAULTS)), [])
        self.assertEqual(config.format_problems([("error", "x")]), ["[error] x"])

    def test_port_range_and_duplicates(self):
        out = self.levels(self.cfg(dns__port=70000))
        self.assertTrue(any(l == "error" and "dns.port" in m and "1-65535" in m for l, m in out), out)
        out = self.levels(self.cfg(dashboard__port=8080))
        self.assertTrue(any("proxy.listen_port" in m and "same" not in m and "port 8080" in m for _, m in out), out)

    def test_upstream_syntax(self):
        for bad in ("bad host", "1.1.1.1:99999", "tls://", ""):
            c = self.cfg(dns__upstream=["9.9.9.9", bad])
            self.assertTrue(any(l == "error" and "dns.upstream" in m for l, m in self.levels(c)), bad)
        for good in ("9.9.9.9", "1.1.1.1:5353", "tls://dns.quad9.net", "tls://9.9.9.9:853", "2606:4700:4700::1111"):
            self.assertEqual(config.validate_config(self.cfg(dns__upstream=[good])), [], good)

    def test_modes(self):
        self.assertTrue(any("upstream_mode" in m for _, m in self.levels(self.cfg(dns__upstream_mode="fastest"))))
        self.assertTrue(any("block_mode" in m for _, m in self.levels(self.cfg(dns__block_mode="drop"))))

    def test_allowed_networks(self):
        out = self.levels(self.cfg(dns__allowed_networks=["192.168.0.0/16", "banana"]))
        self.assertTrue(any("banana" in m for _, m in out))

    def test_list_urls_must_be_https(self):
        c = copy.deepcopy(DEFAULTS)
        c["categories"]["ads"]["sources"].append("http://example.com/hosts")
        self.assertTrue(any(l == "error" and "https://" in m and "categories.ads" in m for l, m in self.levels(c)))
        c = copy.deepcopy(DEFAULTS)
        c["filters"]["lists"]["easylist"]["url"] = "ftp://x/y"
        self.assertTrue(any(l == "error" and "filters.lists.easylist" in m for l, m in self.levels(c)))
        c = copy.deepcopy(DEFAULTS)
        c["safety"]["allow_http"] = True
        c["categories"]["ads"]["sources"].append("http://example.com/hosts")
        out = self.levels(c)
        self.assertFalse(any(l == "error" for l, _ in out), out)             # allowed, but flagged
        self.assertTrue(any(l == "warning" and "http" in m for l, m in out))

    def test_clients(self):
        c = copy.deepcopy(DEFAULTS)
        c["clients"] = [{"name": "Kid", "ids": ["192.168.1.50", "nope"], "categories_on": ["adult", "ghost"]},
                        {"name": "NoIds"}, "text"]
        out = self.levels(c)
        self.assertTrue(any(l == "error" and "nope" in m for l, m in out))
        self.assertTrue(any(l == "error" and "NoIds" in m and "ids" in m for l, m in out))
        self.assertTrue(any(l == "error" and "clients[2]" in m for l, m in out))
        self.assertTrue(any(l == "warning" and "ghost" in m for l, m in out))

    def test_unknown_service_and_bypass_hosts_and_dashboard_are_warnings(self):
        c = copy.deepcopy(DEFAULTS)
        c["blocked_services"] = ["tiktok", "nonesuch"]
        c["proxy"]["bypass_hosts"] = ["good.example.com"]
        c["dashboard"]["host"] = "0.0.0.0"
        c["dashboard"]["token"] = ""
        out = self.levels(c)
        self.assertEqual({l for l, _ in out}, {"warning"})
        text = " | ".join(m for _, m in out)
        for needle in ("nonesuch", "no token"):
            self.assertIn(needle, text)
        c["proxy"]["bypass_hosts"].append("bad host!")                     # a host no consumer can match is an error
        self.assertTrue(any(l == "error" and "bad host!" in m for l, m in self.levels(c)))
        c["proxy"]["bypass_hosts"].pop()
        c["dashboard"]["token"] = "s3cret"
        self.assertFalse(any("no token" in m for _, m in self.levels(c)))

    def test_local_forward_problems_are_reported(self):
        c = copy.deepcopy(DEFAULTS)
        c["dns"]["local_forward"] = {"domains": ["lan"], "server": "not a host!"}
        self.assertTrue(any(l == "error" and "local_forward" in m for l, m in self.levels(c)))

    def test_wrong_shapes_are_hard_errors(self):
        with tempfile.TemporaryDirectory() as d:
            for body, needle in (('{"dns": {"upstream": "1.1.1.1"}}', "dns.upstream"),
                                 ('{"dns": {"port": "53"}}', "dns.port"),
                                 ('{"clients": {}}', "clients"),
                                 ('{"categories": {"ads": 5}}', "categories.ads"),
                                 ('{"proxy": []}', "proxy"),
                                 ('{"filters": {"lists": []}}', "filters.lists")):
                f = pathlib.Path(d, "c.json")
                f.write_text(body, encoding="utf-8")
                with self.assertRaises(ConfigError, msg=body) as cm:
                    config.load_config(str(f))
                self.assertIn(needle, str(cm.exception), body)

    def test_validate_config_reports_shape_errors_instead_of_raising(self):
        c = copy.deepcopy(DEFAULTS)
        c["dns"]["upstream"] = "1.1.1.1"
        out = config.validate_config(c)
        self.assertEqual(out[0][0], "error")

    def test_new_defaults_exist_and_the_defaults_file_is_current(self):
        self.assertIs(DEFAULTS["filters"]["allow_scriptlets"], False)
        self.assertIs(DEFAULTS["proxy"]["allow_local_destinations"], False)
        self.assertIn("allow_scriptlets", (ROOT / "config.defaults.json").read_text(encoding="utf-8"))
        # and they are known keys: no "unknown setting" warning for them
        self.assertEqual(config.unknown_keys({"filters": {"allow_scriptlets": True},
                                               "proxy": {"allow_local_destinations": False}}), [])


class PruneGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="nb-prune-"))
        self.data = self.tmp / "data"
        self.data.mkdir()
        self.cfg = {"categories": {"ads": {"sources": ["https://a.example/hosts"]},
                                   "regional_ads": {"sources": ["https://r.example/hosts"]},
                                   "trackers": {"sources": []}}}
        self.patch = mock.patch.object(lists, "DATA_DIR", self.data)
        self.patch.start()
        self.env = mock.patch.dict(os.environ)
        self.env.start()
        os.environ.pop("NETBLOCK_ONLINE", None)                                     # online mode unless a test says so

    def tearDown(self):
        self.env.stop()
        self.patch.stop()
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def old(self, name, text="x\n", age=3 * 86400):
        p = write(self.data / name, text)
        t = time.time() - age
        os.utime(p, (t, t))
        return p

    def keep_files(self):
        out = []
        for cat, c in self.cfg["categories"].items():
            for u in c["sources"]:
                out.append(self.old(lists.cache_path(cat, u).name))
        return out

    def test_offline_mode_never_prunes(self):
        self.old("ads_0123456789.txt")
        os.environ["NETBLOCK_ONLINE"] = "0"
        self.assertEqual(lists._prune_cache(self.cfg), [])
        self.assertTrue((self.data / "ads_0123456789.txt").exists())

    def test_removes_only_abandoned_files_of_configured_categories(self):
        keep = self.keep_files()
        gone = self.old("ads_0123456789.txt")                                       # abandoned source of a category
        for name in ("ads_NOTHEX0123.txt", "ads_012345678.txt", "ads_01234567890.txt", "other_0123456789.txt",
                     "ads_0123456789.txt.bak", "manifest.json", "regional_0123456789.txt", "settings.txt"):
            self.old(name)                                                          # none of these match the rule
        removed = lists._prune_cache(self.cfg)
        self.assertEqual(removed, ["ads_0123456789.txt"])
        self.assertFalse(gone.exists())
        for p in keep:
            self.assertTrue(p.exists(), p)
        for name in ("ads_NOTHEX0123.txt", "ads_012345678.txt", "ads_01234567890.txt", "other_0123456789.txt",
                     "ads_0123456789.txt.bak", "manifest.json", "regional_0123456789.txt", "settings.txt"):
            self.assertTrue((self.data / name).exists(), name)

    def test_category_prefix_is_anchored(self):
        """'regional_ads_...' must not be treated as a file of category 'ads' (and vice versa)."""
        self.cfg["categories"].pop("regional_ads")
        self.old("regional_ads_0123456789.txt")
        self.assertEqual(lists._prune_cache(self.cfg), [])                          # 'regional_ads' not configured

    def test_does_not_descend_into_folders_or_touch_directories(self):
        (self.data / "filters").mkdir()
        self.old("filters/ads_0123456789.txt")
        (self.data / "ads_aaaaaaaaaa.txt").mkdir()                                  # a DIRECTORY with a matching name
        self.assertEqual(lists._prune_cache(self.cfg), [])
        self.assertTrue((self.data / "filters" / "ads_0123456789.txt").exists())
        self.assertTrue((self.data / "ads_aaaaaaaaaa.txt").is_dir())

    def test_refuses_to_delete_more_than_three(self):
        names = ["ads_%010d.txt" % i for i in range(4)]
        for n in names:
            self.old(n)
        with self.assertLogs("netblock.lists", "WARNING") as cm:
            self.assertEqual(lists._prune_cache(self.cfg), [])
        self.assertTrue(all((self.data / n).exists() for n in names))
        self.assertIn("not pruning", cm.output[0])
        # exactly three is still allowed
        (self.data / names[0]).unlink()
        self.assertEqual(len(lists._prune_cache(self.cfg)), 3)

    def test_a_fresh_non_empty_file_is_kept_an_empty_or_old_one_goes(self):
        fresh = self.old("ads_aaaaaaaaaa.txt", "data\n", age=60)
        empty = self.old("ads_bbbbbbbbbb.txt", "", age=60)
        old = self.old("ads_cccccccccc.txt", "data\n", age=2 * 86400)
        with self.assertLogs("netblock.lists", "WARNING"):
            removed = lists._prune_cache(self.cfg)
        self.assertEqual(sorted(removed), ["ads_bbbbbbbbbb.txt", "ads_cccccccccc.txt"])
        self.assertTrue(fresh.exists())
        self.assertFalse(empty.exists())
        self.assertFalse(old.exists())

    def test_no_categories_means_nothing_to_do(self):
        self.old("ads_0123456789.txt")
        self.assertEqual(lists._prune_cache({"categories": {}}), [])
        self.assertTrue((self.data / "ads_0123456789.txt").exists())

    def test_a_config_whose_sources_differ_never_touches_files_outside_the_data_dir(self):
        outside = self.tmp / "outside"
        outside.mkdir()
        decoys = [write(outside / "ads_0123456789.txt"), write(self.tmp / "ads_0123456789.txt"),
                  write(self.tmp / "data.txt")]
        sibling = self.tmp / "data2"
        sibling.mkdir()
        decoys.append(write(sibling / "ads_0123456789.txt"))
        for p in decoys:
            os.utime(p, (time.time() - 5 * 86400,) * 2)
        self.cfg["categories"]["ads"]["sources"] = ["https://completely.different/source"]   # all swapped
        self.old("ads_0123456789.txt")                                                       # the only prunable file
        lists._prune_cache(self.cfg)
        for p in decoys:
            self.assertTrue(p.exists(), p)

    def test_download_sources_prunes_through_the_guard(self):
        self.old("ads_0123456789.txt")
        os.environ["NETBLOCK_ONLINE"] = "0"
        cfg = copy.deepcopy(DEFAULTS)
        cfg["categories"] = {"ads": {"enabled": False, "sources": ["https://x.example/y"]}}
        res = lists.download_sources(cfg)                                           # offline: prune is skipped
        self.assertEqual(tuple(res), (0, 0))
        self.assertTrue((self.data / "ads_0123456789.txt").exists())


class CliAdditions(unittest.TestCase):
    def test_user_files_check(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            user, legacy = d / "data" / "user", d / "root"
            legacy.mkdir()
            self.assertEqual(cli.check_user_files(user, legacy).level, "ok")           # not created yet: fine
            self.assertIn("created at the next start", cli.check_user_files(user, legacy).detail)
            user.mkdir(parents=True)
            r = cli.check_user_files(user, legacy)
            self.assertEqual((r.level, r.detail), ("ok", str(user)))
            write(legacy / "allowlist.txt")
            r = cli.check_user_files(user, legacy)
            self.assertEqual(r.level, "warn")
            self.assertIn("allowlist.txt", r.detail)
            self.assertIn("moved", r.detail)
            with mock.patch.object(cli.os, "access", return_value=False):
                self.assertIn("not writable", cli.check_user_files(user, legacy).detail)

    def test_doctor_prints_the_home_in_effect(self):
        r = cli.check_home({"NETBLOCK_HOME": "/srv/nb"}, in_site=False)
        self.assertEqual(r.level, "ok")
        self.assertIn("NETBLOCK_HOME=/srv/nb", r.detail)
        r = cli.check_home({}, in_site=False)
        self.assertIn("NETBLOCK_HOME not set", r.detail)
        self.assertIn(str(config.ROOT), r.detail)
        lines = []
        with mock.patch.object(cli, "check_modules", return_value=[]), \
                mock.patch.object(cli, "check_mitm_permissions", return_value=cli.Result("ok", "CA", "")), \
                mock.patch.object(cli, "check_lists", return_value=[]), mock.patch.object(cli, "check_ports", return_value=[]), \
                mock.patch.object(cli, "check_network_profile", return_value=cli.Result("ok", "np", "")), \
                mock.patch.object(cli, "check_power_plan", return_value=cli.Result("ok", "pp", "")), \
                mock.patch.object(cli, "check_dns_port_owner", return_value=cli.Result("ok", "po", "")):
            cli.run_doctor(out=lines.append)
        self.assertTrue(any("home folder" in ln and "NETBLOCK_HOME" in ln for ln in lines), lines)
        self.assertTrue(any("user files" in ln for ln in lines), lines)

    def test_config_problems_come_back_as_labelled_strings_errors_first(self):
        with tempfile.TemporaryDirectory() as d:
            f = pathlib.Path(d, "c.json")
            f.write_text('{"dns": {"upstream_mode": "nope"}, "proxy": {"bypass_hosts": ["bad host!"]}}', encoding="utf-8")
            cfg, problems = cli.load_config_problems(str(f))
            self.assertIsNotNone(cfg)
            self.assertTrue(problems[0].startswith("[error]"), problems)
            self.assertTrue(problems[-1].startswith("[warning]"), problems)

    def test_config_check_exit_codes(self):
        with mock.patch.object(cli, "load_config_problems", return_value=({}, ["[warning] bypass looks odd"])):
            self.assertEqual(cli.main(["config", "check"]), 0)                      # warnings alone pass
        with mock.patch.object(cli, "load_config_problems",
                               return_value=({}, ["[error] dns.port is 0", "[warning] w"])):
            self.assertEqual(cli.main(["config", "check"]), 1)
        with mock.patch.object(cli, "load_config_problems", return_value=({}, ["legacy plain problem"])):
            self.assertEqual(cli.main(["config", "check"]), 1)                      # unlabelled counts as an error

    def test_help_documents_unpin_and_the_environment(self):
        r = subprocess.run([sys.executable, "-m", "netblock", "--help"], cwd=str(ROOT), capture_output=True, text=True,
                           timeout=60, env=dict(os.environ))
        self.assertEqual(r.returncode, 0, r.stderr)
        for needle in ("unpin", "NETBLOCK_HOME", "NETBLOCK_USER_DIR", "config check"):
            self.assertIn(needle, r.stdout)

    def test_code_paths_use_the_code_root_not_the_data_home(self):
        cmd = cli.proxy_command({"proxy": {"listen_host": "0.0.0.0", "listen_port": 8080}}, mitmdump="mitmdump",
                                confdir="/c")
        self.assertEqual(pathlib.Path(cmd[2]), config.CODE_ROOT / "netblock" / "proxy_addon.py")

    def test_run_and_update_migrate_first(self):
        with mock.patch.object(cli, "migrate_user_files") as mig, mock.patch.object(cli.subprocess, "call", return_value=0):
            cli.cmd_run("dns", [])
        mig.assert_called_once()


if __name__ == "__main__":
    unittest.main()
