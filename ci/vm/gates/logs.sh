# How the gates on the egress proxy read a log, and `said` for every gate (Story 5.5, AC11): through
# `without_erase`, since a tool may begin a line with the sequence that erases it, as Compose 2.26 of Debian 13
# does. A check anchored at the start of a line would fail then, and a check that a line is absent would pass for
# nothing. ci/test_vm_gates.py holds them to it.
without_erase() { sed 's/\x1b\[2K//g'; }
# What `unit` wrote since the gate began, one message a line.
journal_of() { sudo journalctl --no-pager -o cat --since "$begun" -u "$1" | without_erase; }
