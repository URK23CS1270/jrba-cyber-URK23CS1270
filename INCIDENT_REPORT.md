# Cybersecurity Incident Report

## 1. Summary

The investigation identified suspicious SSH authentication activity and multiple web attack attempts against Sembaruthi Pharmacy's server. The main suspicious external IP was 203.0.113.45, which generated 41 failed SSH login attempts against the root account before successfully accessing the backup and support accounts. Another IP, 203.0.113.77, performed several web probing activities.

## 2. Timeline

- November 17, 2026: IP 203.0.113.77 attempted to access the /.env file, SQL injection payloads, directory traversal paths and an XSS payload.
- November 18, 2026, 02:10:03: Repeated SSH login failures against root started from 203.0.113.45.
- 02:19:07: Successful SSH login to the backup account.
- 02:21:40: A new support user account was created using sudo.
- 02:22:05: The support account password was changed.
- 02:47:30: Successful SSH login to the support account.
- 10:05:12: Nginx was restarted.

## 3. Impact

The successful SSH logins and creation of a new support account indicate a potential unauthorized access incident. The web server also received suspicious requests involving sensitive file discovery and common injection techniques. The available logs do not independently confirm data theft or successful exploitation of the web vulnerabilities.

## 4. Containment

Restrict external SSH access to trusted IP addresses. Disable or temporarily lock suspicious accounts after preserving relevant evidence. Block confirmed malicious source IP addresses at the firewall and review active sessions.

## 5. Eradication and Recovery

Review the backup and support accounts, rotate potentially exposed passwords and SSH keys, and inspect sudo activity. Check server configurations and application files for unauthorized changes. Restore affected services from trusted backups if necessary and verify that Nginx operates correctly.

## 6. Lessons Learned

Enable multi-factor authentication, restrict SSH access, monitor repeated login failures and maintain centralized security logs. Implement web application firewalls, input validation and regular vulnerability assessments. Investigate suspicious HTTP responses instead of assuming that an attack succeeded based only on a status code.