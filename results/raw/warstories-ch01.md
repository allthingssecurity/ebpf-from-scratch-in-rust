# War stories, chapter 1

(OUTLINE.md war stories 3 to 5 come from building ch01-hello; this file adds what turned up while writing.)

## Uninvited programs in the counter

Two reruns of code/ch01-hello/run.sh while other writers were using ebpf1 counted far more than the 20 commands the
script starts: results/raw/ch01-hello-login.txt (39 names, 74 starts, 23 of them ours) and ch01-hello-2.txt (124
starts, 101 not ours). The extra names are Ubuntu's /etc/update-motd.d scripts (00-header, 50-motd-news,
91-release-upgrade cut to 15 characters, ...) and the programs they start. pam_motd runs them for every SSH session,
including non-interactive `ssh host command` sessions such as the other writers' on.sh calls (research/notes-ch02.md).
About 50 program starts per login. Used in ch01 section 1.7 as the answer to "what is starting on this box?".
