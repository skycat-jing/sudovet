import unittest

from sudovet.parser import logical_lines, parse, parse_commands, parse_spec, split_list
from sudovet.rules import analyse_text


class ParserTests(unittest.TestCase):
    def test_logical_lines_join_continuation(self):
        text = "alice ALL = \\\n  /usr/bin/ls, \\\n  /usr/bin/cat\nbob ALL = ALL\n"
        lines = logical_lines(text)
        self.assertEqual(lines[0][0], 1)
        self.assertIn("/usr/bin/cat", lines[0][1])
        self.assertEqual(lines[1][0], 4)

    def test_split_list_respects_quotes(self):
        self.assertEqual(split_list('a, "b, c", d'), ["a", '"b, c"', "d"])

    def test_parse_spec_users_hosts(self):
        spec = parse_spec("alice, bob webserver = (root) /usr/bin/ls", 1)
        self.assertEqual(spec.users, ["alice", "bob"])
        self.assertEqual(spec.hosts, ["webserver"])
        self.assertEqual(spec.runas, ["root"])
        self.assertEqual(spec.commands[0].text, "/usr/bin/ls")

    def test_parse_spec_all_hosts(self):
        spec = parse_spec("%sudo ALL=(ALL:ALL) ALL", 1)
        self.assertEqual(spec.users, ["%sudo"])
        self.assertEqual(spec.hosts, ["ALL"])
        self.assertEqual(spec.runas, ["ALL", "ALL"])
        self.assertEqual(spec.commands[0].text, "ALL")

    def test_tags(self):
        commands = parse_commands("(root) NOPASSWD: /usr/bin/ls, PASSWD: /usr/bin/cat")
        self.assertIn("NOPASSWD", commands[0].tags)
        self.assertEqual(commands[1].tags, {"PASSWD"})

    def test_tag_flips(self):
        commands = parse_commands("NOPASSWD: PASSWD: /usr/bin/ls")
        self.assertNotIn("NOPASSWD", commands[0].tags)
        self.assertIn("PASSWD", commands[0].tags)

    def test_parse_aliases_and_defaults(self):
        parsed = parse(
            "Defaults env_reset\n"
            "User_Alias ADMINS = alice, bob\n"
            "Cmnd_Alias PKG = /usr/bin/apt, /usr/bin/apt-get\n"
            "alice ALL = (root) PKG\n"
        )
        self.assertEqual(len(parsed.aliases), 2)
        self.assertEqual(parsed.defaults[0].settings, ["env_reset"])
        self.assertEqual(parsed.specs[0].commands[0].text, "PKG")

    def test_comments_removed(self):
        parsed = parse("# a comment\nalice ALL = ALL # trailing\n")
        self.assertEqual(len(parsed.specs), 1)
        self.assertEqual(parsed.specs[0].commands[0].text, "ALL")

    def test_hash_in_quoted_value_kept(self):
        parsed = parse('Defaults secure_path="/usr/bin:/bin"\nDefaults logfile="/var/log/#sudo.log"\n')
        self.assertIn('logfile="/var/log/#sudo.log"', parsed.defaults[1].settings)

    def test_defaults_binding(self):
        parsed = parse("Defaults:alice !requiretty\n")
        self.assertEqual(parsed.defaults[0].binding, ":alice")
        self.assertEqual(parsed.defaults[0].settings, ["!requiretty"])

    def test_include_lines_skipped(self):
        parsed = parse("#includedir /etc/sudoers.d\n@include /etc/sudoers.local\n")
        self.assertEqual(parsed.specs, [])


class RuleTests(unittest.TestCase):
    def rules(self, text):
        return [f.rule for f in analyse_text(text)]

    def test_nopasswd_all(self):
        self.assertEqual(self.rules("alice ALL=(ALL) NOPASSWD: ALL"), ["nopasswd-all"])

    def test_all_without_nopasswd_clean(self):
        self.assertEqual(self.rules("alice ALL=(ALL) ALL"), [])

    def test_sudoedit(self):
        self.assertEqual(self.rules("alice ALL=(root) sudoedit /etc/app/*.conf"), ["sudoedit-unrestricted", "wildcard-command"])

    def test_shell_escape_vim(self):
        self.assertEqual(self.rules("alice ALL=(ALL) /usr/bin/vim"), ["shell-escape"])

    def test_shell_escape_python(self):
        self.assertEqual(self.rules("alice ALL=(ALL) /usr/bin/python3"), ["shell-escape"])

    def test_shell_escape_with_path(self):
        self.assertEqual(self.rules("alice ALL=(ALL) /bin/bash"), ["shell-escape"])

    def test_wildcard_command(self):
        self.assertEqual(self.rules("alice ALL=(root) /usr/bin/cat /var/log/*.log"), ["wildcard-command"])

    def test_chmod_wildcard(self):
        self.assertEqual(self.rules("alice ALL=(root) /bin/chmod 644 /srv/*"), ["chmod-chown-wildcard"])

    def test_chown_wildcard(self):
        self.assertEqual(self.rules("alice ALL=(root) /bin/chown root:root /srv/*"), ["chmod-chown-wildcard"])

    def test_chmod_specific_file_clean(self):
        self.assertEqual(self.rules("alice ALL=(root) /bin/chmod 644 /srv/app/config"), [])

    def test_nopasswd_shell(self):
        rules = self.rules("alice ALL=(root) NOPASSWD: /bin/bash")
        self.assertIn("shell-escape", rules)
        self.assertIn("nopasswd-broad", rules)

    def test_nopasswd_wildcard(self):
        rules = self.rules("alice ALL=(root) NOPASSWD: /usr/bin/cat /var/log/*")
        self.assertIn("nopasswd-broad", rules)

    def test_nopasswd_single_command_clean(self):
        self.assertEqual(self.rules("deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart app"), [])

    def test_runas_specific_user_nopasswd_all(self):
        self.assertEqual(self.rules("alice ALL=(www-data) NOPASSWD: ALL"), ["nopasswd-all"])

    def test_defaults_requiretty_off(self):
        self.assertEqual(self.rules("Defaults requiretty=off"), ["defaults-requiretty-off"])

    def test_defaults_lecture_never(self):
        self.assertEqual(self.rules("Defaults lecture=never"), ["defaults-lecture-never"])

    def test_defaults_env_reset_off(self):
        self.assertEqual(self.rules("Defaults env_reset=off"), ["defaults-env-reset-off"])

    def test_defaults_targetpw_optional(self):
        self.assertEqual(self.rules("Defaults targetpw optional"), ["defaults-targetpw-optional"])

    def test_defaults_use_pty_clean(self):
        self.assertEqual(self.rules("Defaults use_pty"), [])

    def test_alias_expansion(self):
        text = "Cmnd_Alias SHELLS = /bin/bash, /bin/sh\nalice ALL=(root) NOPASSWD: SHELLS\n"
        rules = self.rules(text)
        self.assertIn("shell-escape", rules)
        self.assertIn("nopasswd-broad", rules)

    def test_alias_nopasswd_all_not_flagged(self):
        text = "Cmnd_Alias PKG = /usr/bin/apt update\nalice ALL=(root) NOPASSWD: PKG\n"
        self.assertEqual(self.rules(text), [])

    def test_multiple_users_subject(self):
        finding = analyse_text("alice, bob ALL=(ALL) NOPASSWD: ALL")[0]
        self.assertEqual(finding.subject, "alice bob")

    def test_sorted_by_severity(self):
        text = "Defaults lecture=never\nalice ALL=(ALL) NOPASSWD: ALL\n"
        findings = analyse_text(text)
        self.assertEqual(findings[0].severity, "high")
        self.assertEqual(findings[-1].severity, "low")

    def test_continuation_line_reports_start(self):
        text = "alice ALL=(root) \\\n  NOPASSWD: \\\n  ALL\n"
        finding = analyse_text(text)[0]
        self.assertEqual(finding.line, 1)

    def test_unrelated_spec_clean(self):
        self.assertEqual(self.rules("backup ALL=(root) /usr/bin/rsync -a /srv/data /backup/data"), [])


if __name__ == "__main__":
    unittest.main()
