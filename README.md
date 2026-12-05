# 🔐 SaffronVault

A fast, zero-dependency **dark-mode & saffron-accented cloud vault** for storing credentials, secure notes, and image or folder links—powered by single-file HTML/CSS/JavaScript architecture and real-time **Google Firebase Cloud Firestore** synchronization.

🌐 **Live Web App:** [https://sahio2803.github.io/SaffronVault/](https://sahio2803.github.io/SaffronVault/)  
👤 **Built by:** [Sahil Gupta (`@sahio2803`)](https://sahio2803.neocities.org/)

---

### ✨ Key Features

- **Role-Based Access Control (RBAC):** Dedicated `admin` management for creating accounts, setting default or custom passwords, and overseeing system access while keeping regular users' vaults strictly isolated.
- **Optional TOTP Two-Factor Authentication:** Built-in authenticator setup and verification flow with password-reset support.
- **Granular Vault Storage & Sharing:** Organize credentials, notes, and Google Drive public-link images with custom tags, compact `#1` note labels, card rearrangement, 1-click tap-to-copy, and selective sharing with specific users or everyone.
- **30-Day Soft-Delete Trash & Backup:** Safely recover deleted items within 30 days without accidental permanent purges, plus `.json` export/import backups.
- **Real-Time Persistence & Offline Resilience:** Incremental Firestore cloud sync backed by local caching (`localStorage` / `IndexedDB`) so data persists reliably across reloads.

---

### 🛠️ Tech Stack

- **Architecture:** Self-contained single-file HTML5, CSS3, and Vanilla JavaScript (ES6+)
- **Security & Auth:** Web Crypto API & TOTP Authenticator verification
- **Database:** Google Firebase Cloud Firestore (real-time incremental sync)
- **Hosting:** GitHub Pages (`sahio2803.github.io/SaffronVault`)

---

### 🚀 Quick Start

1. Open the live app at **[https://sahio2803.github.io/SaffronVault/](https://sahio2803.github.io/SaffronVault/)**.
2. Sign in with your assigned user credentials (or admin account).
3. Add credentials, notes, or tagged links, enable optional 2FA in profile settings, and copy any field with a single tap.

---

### 🔗 Author & Portfolio
### 🔗 Author & Portfolio

- **Portfolio:** [https://sahio2803.neocities.org/](https://sahio2803.neocities.org/)
- **About.me:** [https://about.me/sahio2803](https://about.me/sahio2803)
- **GitHub:** [https://github.com/sahio2803](https://github.com/sahio2803)
- **LinkedIn:** [https://www.linkedin.com/in/sahio2803/](https://www.linkedin.com/in/sahio2803/)
- **Instagram:** [@sahio2803](https://www.instagram.com/sahio2803/)

