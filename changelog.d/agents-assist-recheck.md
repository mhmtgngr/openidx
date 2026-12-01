### Added

- "Why can't I connect?": when a device fails a security check, **Check my device again** waits for the device's next report (agents report about every half minute) and shows the new answer, or says after a minute that the device has not reported. Nothing new runs on the device, so it works with every agent already installed. The diagnosis answer now carries `reported_at`, the device's last report time.
