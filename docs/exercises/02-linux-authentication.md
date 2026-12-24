# Exercise 2: failed login on Linux

**Goal:** check that Linux login events are collected, and investigate one failed login.

**Where:** only on the Ubuntu endpoint of the lab, with a new test account that has no special rights.

1. Check that the Linux agent is healthy and that authentication logs arrive.
2. At the Linux console, try to log in once with the test account and a wrong password. Do not use the network, and do not repeat it.
3. Search the authentication events of this machine for the time and the account. Check `event.outcome`, `event.code` and the source fields.
4. Confirm that this is one mistyped password and not an attack. Write down which fields you expected and which you found.
5. Do not expect an alert. The SSH rule does not cover logins at the console.
6. Save your evidence, then delete the test account in the normal way.

This exercise does not change the firewall, the lockout policy or the password policy.
