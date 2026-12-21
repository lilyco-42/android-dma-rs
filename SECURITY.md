# Security policy

Report vulnerabilities privately through GitHub's security-advisory feature. The project intentionally excludes arbitrary process memory access, physical-address disclosure, page-table manipulation, and attempts to bypass SELinux, IOMMU, or protected heap policy. The CLI's protected-heap name check is defense in depth, not a substitute for kernel policy.
