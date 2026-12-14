<div align="center">

# 🛡️ AI-Based Detection of Cyber Threats in Unidirectional IP Traffic

**Full-Stack Cybersecurity Threat Detection & SOC Analytics Platform powered by Java 21, Spring Boot 3, Oracle Tribuo ML, React.js, and MySQL 8**

[![Java](https://img.shields.io/badge/Java-21-ED8B00?style=for-the-badge&logo=openjdk&logoColor=white)](https://openjdk.org/projects/jdk/21/)
[![Spring Boot](https://img.shields.io/badge/Spring%20Boot-3.4.1-6DB33F?style=for-the-badge&logo=springboot&logoColor=white)](https://spring.io/projects/spring-boot)
[![React](https://img.shields.io/badge/React-18.3.1-61DAFB?style=for-the-badge&logo=react&logoColor=black)](https://react.dev/)
[![Vite](https://img.shields.io/badge/Vite-5.4.11-646CFF?style=for-the-badge&logo=vite&logoColor=white)](https://vitejs.dev/)
[![MySQL](https://img.shields.io/badge/MySQL-8.0-4479A1?style=for-the-badge&logo=mysql&logoColor=white)](https://www.mysql.com/)
[![Oracle Tribuo](https://img.shields.io/badge/Oracle%20Tribuo-4.3.2-F80000?style=for-the-badge&logo=oracle&logoColor=white)](https://tribuo.org/)
[![Status](https://img.shields.io/badge/Project%20Status-In%20Active%20Development-yellow?style=for-the-badge)](#development-progress-table)

[Overview](#-project-overview) • [Architecture](#-system-architecture) • [Modules](#-complete-description-of-all-8-project-modules) • [Setup](#-installation-and-setup-instructions) • [Run Guide](#-how-to-run-the-frontend-and-backend) • [Dataset](#-dataset-information-and-official-dataset-sources) • [Progress](#-development-progress-table)

</div>

---

## 📑 Table of Contents

1. [🛡️ Project Title](#-ai-based-detection-of-cyber-threats-in-unidirectional-ip-traffic)
2. [🌐 Project Overview](#-project-overview)
3. [🎯 Project Objectives](#-project-objectives)
4. [✨ Key Features](#-key-features)
5. [🧰 Technology Stack](#-technology-stack)
6. [🏗️ System Architecture](#-system-architecture)
7. [🧩 Complete Description of All 8 Project Modules](#-complete-description-of-all-8-project-modules)
8. [📂 Project Folder Structure](#-project-folder-structure)
9. [⚙️ Prerequisites and Software Requirements](#-prerequisites-and-software-requirements)
10. [🚀 Installation and Setup Instructions](#-installation-and-setup-instructions)
11. [🗄️ Database Configuration](#-database-configuration)
12. [▶️ How to Run the Frontend and Backend](#-how-to-run-the-frontend-and-backend)
13. [📊 Dataset Information and Official Dataset Sources](#-dataset-information-and-official-dataset-sources)
14. [🔄 Application Workflow](#-application-workflow)
15. [📈 Development Progress Table](#-development-progress-table)
16. [🔮 Future Enhancements](#-future-enhancements)
17. [🔐 Security Considerations](#-security-considerations)
18. [🤝 Contribution Guidelines](#-contribution-guidelines)
19. [📜 License Information](#-license-information)
20. [👨‍💻 Project Information](#-project-information)

---

## 🌐 Project Overview

Modern enterprise networks, critical infrastructure links, and data-diode environments frequently generate **unidirectional IP traffic**—single-direction packet flows where return-path telemetry is unavailable or intentionally isolated. Traditional signature-based intrusion detection systems struggle when bidirectional session state is incomplete and often fail against evolving scan, flood, exfiltration, and command-and-control patterns.

**AI-Based Detection of Cyber Threats in Unidirectional IP Traffic** (`CyberShield AI`) is an end-to-end cybersecurity web application built entirely on a **pure Java + React + MySQL** stack—without Python or external AI APIs. It ingests unidirectional IP flow records, runs automated data cleaning and normalization, trains and evaluates an embedded **Oracle Tribuo** Java machine learning classifier, classifies traffic into normal or threat categories with confidence scores, raises severity-ranked security alerts, and exports audit-ready CSV and PDF reports.

> [!NOTE]
> **Development Notice:** Core implementation across all eight backend and frontend modules is in place in the repository, while full CIC-IDS2017 dataset benchmarking, live MySQL 8 dataset validation, and final academic deliverables are actively in progress and scheduled for completion in upcoming updates.

---

## 🎯 Project Objectives

- **Detect Cyber Threats in Unidirectional Flows:** Analyze single-direction IP flow attributes (packet rate, byte rate, duration, TCP flags, destination port risk, and flow entropy) without requiring bidirectional handshake reconstruction.
- **Pure Java Machine Learning:** Train, evaluate, and serve a classification model natively inside Spring Boot 3 using **Oracle Tribuo 4.3.2** (no Python microservices or third-party AI APIs).
- **Automated Preprocessing Pipeline:** Clean raw flow datasets through missing-value imputation, duplicate deduplication, behavioral feature extraction, and Min-Max `[0.0, 1.0]` normalization.
- **SOC-Grade Web Console:** Provide a dark-themed, responsive React.js Security Operations Center (SOC) dashboard with interactive visualizations, real-time flow inspection, alert triage, and CSV/PDF reporting.
- **Security & Least-Privilege Persistence:** Enforce JWT stateless authentication, BCrypt password hashing, role-based access control (`ADMIN` / `ANALYST`), and environment-driven MySQL 8 credentials with zero hardcoded secrets.

---

## ✨ Key Features

- 🔐 **Stateless JWT Authentication & RBAC:** Secure user registration, login/logout, BCrypt hashing, and role-based endpoints (`ADMIN` vs `ANALYST`).
- 📊 **Interactive SOC Dashboard:** Live KPI telemetry, SVG donut and bar charts for traffic ratios and threat distributions, protocol/severity breakdowns, and recent alert feeds.
- 📥 **CSV & Manual Flow Ingestion:** Multipart CSV dataset upload with header-alias resolution, IP/format validation, sample CSV download, batch tracking, and single-flow entry.
- 🧹 **4-Stage Preprocessing Pipeline:** Median/default imputation, canonical 8-tuple duplicate removal, derived feature extraction, and Min-Max normalization persisted to MySQL.
- 🤖 **Embedded Oracle Tribuo ML Engine:** In-JVM CART Decision Tree training (`80/20` train-test split), live accuracy/precision/recall/F1 metrics, confusion matrix visualization, batch detection, and single-flow probability breakdown.
- 🚨 **Automated Alert Lifecycle:** Automatic creation of `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW` alerts on malicious predictions with search, multi-filter triage, status transitions, and resolution notes.
- 📄 **CSV & PDF Reporting + Audit Logs:** One-click CSV and OpenPDF report generation, admin user management, and immutable system activity audit logs.

---

## 🧰 Technology Stack

| Layer | Technology | Version / Artifact | Purpose |
| :--- | :--- | :--- | :--- |
| **Language (Backend)** | Java | `21` | Core backend and ML execution |
| **Backend Framework** | Spring Boot | `3.4.1` | REST APIs, dependency injection, validation |
| **Security** | Spring Security + JJWT | `3.4.1` / `0.12.6` | BCrypt hashing, JWT auth, RBAC |
| **ORM & Persistence** | Spring Data JPA / Hibernate | `3.4.1` / `6.6.x` | Entity mapping, MySQL queries, DDL updates |
| **Database** | MySQL Server & Connector/J | `8.0` / `mysql-connector-j` | Relational storage for flows, models, alerts, logs |
| **Machine Learning** | Oracle Tribuo | `4.3.2` (`tribuo-classification-tree`, `tribuo-classification-sgd`) | Pure Java ML training, evaluation, and inference |
| **CSV & PDF Export** | Apache Commons CSV + OpenPDF | `1.12.0` / `2.0.3` | Dataset parsing and downloadable detection reports |
| **Build Tool (Backend)** | Apache Maven | `3.x` | Dependency management, builds, and Surefire tests |
| **Frontend Library** | React.js | `18.3.1` | Component-driven SOC user interface |
| **Frontend Bundler** | Vite | `5.4.11` (`@vitejs/plugin-react` `4.3.4`) | Dev server (`5173`), `/api` proxy, production builds |
| **Testing** | JUnit 5, Spring Test, H2 (test scope) | Spring Boot Test `3.4.1` | End-to-end MockMvc integration testing |

---

## 🏗️ System Architecture

The application follows a layered client-server architecture where the **React + Vite** frontend communicates via `/api/*` REST endpoints with the **Spring Boot 3** backend, which orchestrates **Spring Security**, **Preprocessing**, **Oracle Tribuo ML**, **Reporting**, and **MySQL 8** persistence.

```mermaid
flowchart TD
    User["SOC Analyst / Administrator (Browser)"] -->|"HTTP :5173 (React 18 + Vite)"| Frontend["React Dark-Theme SOC UI"]
    Frontend -->|"REST + JWT (/api/* Proxy)"| Security["Spring Security & JWT Filter (:8080)"]

    Security --> AuthCtrl["Module 1: AuthController"]
    Security --> DashCtrl["Module 2: DashboardController"]
    Security --> TrafficCtrl["Module 3: TrafficController"]
    Security --> PreprocCtrl["Module 4: PreprocessingController"]
    Security --> MlCtrl["Modules 5 & 6: MlDetectionController"]
    Security --> AlertCtrl["Module 7: AlertController"]
    Security --> ReportCtrl["Module 8: ReportController & AdminController"]

    TrafficCtrl --> TrafficSvc["TrafficCollectionService (Commons CSV)"]
    PreprocCtrl --> PreprocSvc["PreprocessingService (Impute / Dedup / Normalize)"]
    MlCtrl --> TribuoSvc["TribuoThreatModelService (Oracle Tribuo CART)"]
    TribuoSvc --> AlertSvc["AlertService (Auto-Alert Generation)"]
    ReportCtrl --> ReportSvc["ReportAndAdminService (CSV & OpenPDF)"]

    AuthCtrl --> JPA["Spring Data JPA / Hibernate"]
    DashCtrl --> JPA
    TrafficSvc --> JPA
    PreprocSvc --> JPA
    TribuoSvc --> JPA
    AlertSvc --> JPA
    ReportSvc --> JPA

    JPA -->|"JDBC (:3306, cyber_threats_app)"| DB[("MySQL 8: cyber_threats_db")]
```

---

## 🧩 Complete Description of All 8 Project Modules

### Module 1: User Authentication
- **Purpose:** Secures platform access with registration, login/logout, encrypted passwords, and role-based access control.
- **Implementation:** Uses `BCryptPasswordEncoder`, `CustomUserDetailsService`, `JwtService` (HMAC-SHA256 tokens with runtime key fallback if `JWT_SECRET` is unset), and `AuthController`. The first registered account is automatically provisioned as `ADMIN` (avoiding any hardcoded admin password), and subsequent self-registrations receive `ANALYST`.
- **Key Endpoints:** `POST /api/auth/register`, `POST /api/auth/login`, `GET /api/auth/me`, `POST /api/auth/logout`.
- **Frontend:** `frontend/src/components/AuthView.jsx` with client/server form validation and password confirmation.

### Module 2: Security Dashboard
- **Purpose:** Gives analysts an immediate operational summary of unidirectional network traffic and threat posture.
- **Implementation:** `DashboardService` aggregates total traffic records, normal vs. malicious counts, unclassified count, threat rate percentage, category/protocol/alert-severity distributions, active Tribuo model metrics, and the 8 most recent security alerts.
- **Key Endpoints:** `GET /api/dashboard/summary`, `GET /api/health`, `GET /api/status`.
- **Frontend:** `frontend/src/components/DashboardView.jsx` with KPI cards and custom SVG donut and bar charts.

### Module 3: Unidirectional IP Traffic Collection
- **Purpose:** Collects, validates, and stores unidirectional IP flow captures in MySQL.
- **Implementation:** `TrafficCollectionService` parses `.csv` uploads via Apache Commons CSV with flexible header-alias mapping (`source_ip`/`src_ip`, `destination_ip`/`dst_ip`, ports, protocol, packet/byte counts, duration, TCP flags, flow entropy, optional `label`), validates IP format, computes initial derived rates, tracks `UploadBatch` history, and supports single-flow creation plus a downloadable sample CSV.
- **Key Endpoints:** `POST /api/traffic/upload`, `POST /api/traffic/records`, `GET /api/traffic/records`, `GET /api/traffic/batches`, `GET /api/traffic/sample-csv`.
- **Frontend:** `frontend/src/components/TrafficCollectionView.jsx`.

### Module 4: Traffic Preprocessing
- **Purpose:** Prepares raw unidirectional IP flows for accurate machine learning inference.
- **Implementation:** `PreprocessingService` executes a 4-stage pipeline on a chosen batch or all stored records:
  1. **Missing Value Imputation:** Fills missing ports, protocol (`TCP`), flags (`0`), and positive medians for packet count, byte count, and duration, tracking `imputedFieldsCount`.
  2. **Duplicate Removal:** Removes duplicate flows sharing the canonical 8-tuple `(sourceIp, destinationIp, sourcePort, destinationPort, protocol, packetCount, byteCount, durationMs)`.
  3. **Feature Extraction:** Computes `packetsPerSecond`, `bytesPerPacket`, `synRatio`, `flowEntropy`, and `portRisk`.
  4. **Min-Max Normalization:** Scales features (`normPacketRate`, `normByteRate`, `normDuration`, `normSynRatio`, `normPortRisk`) into `[0.0, 1.0]` and records `PreprocessingRun` audit entries.
- **Key Endpoints:** `POST /api/preprocessing/run`, `GET /api/preprocessing/runs`.
- **Frontend:** `frontend/src/components/PreprocessingView.jsx`.

### Module 5: AI-Based Threat Detection
- **Purpose:** Trains, evaluates, and runs the pure-Java machine learning classifier integrated inside Spring Boot.
- **Implementation:** `TribuoThreatModelService` builds an `ArrayExample<Label>` feature vector (11 flow features) and trains an **Oracle Tribuo `CARTClassificationTrainer`** (`maxDepth = 10`) using an `80/20` `TrainTestSplitter` over a balanced corpus combined with any ground-truth labeled records stored in MySQL. Model evaluation metrics (accuracy, macro precision/recall/F1, per-class metrics, and confusion matrix) are computed via Tribuo's `LabelEvaluator` and stored in `ml_models`.
- **Key Endpoints:** `GET /api/ml/model`, `POST /api/ml/train`, `POST /api/ml/classify`.
- **Frontend:** `frontend/src/components/AiDetectionView.jsx`.

### Module 6: Threat Classification
- **Purpose:** Classifies unidirectional flows into normal or specific threat categories with confidence scores.
- **Implementation:** Supports 6 categories: `BENIGN`, `PORT_SCAN`, `DOS_FLOOD`, `BRUTE_FORCE`, `DATA_EXFILTRATION`, and `BOTNET_BEACON`. Provides both batch classification results (persisted on `traffic_records`) and real-time single-flow inspection returning the predicted label, malicious flag, confidence score, assessed severity, and per-category probability distribution.
- **Key Endpoints:** `GET /api/ml/categories`, `POST /api/ml/predict-single`, `GET /api/traffic/records`.
- **Frontend:** `frontend/src/components/ClassificationView.jsx` (includes quick flow presets for Benign, DoS, and Exfiltration testing).

### Module 7: Alert Management
- **Purpose:** Converts detected malicious traffic into actionable SOC alerts and tracks triage lifecycle.
- **Implementation:** `AlertService` automatically generates a `SecurityAlert` for every flow classified as malicious, deriving `Severity` (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) from threat category, confidence score, and packet volume. Analysts can search by IP/title/category, filter by severity/status/category, and update alert status (`OPEN`, `INVESTIGATING`, `RESOLVED`, `FALSE_POSITIVE`) with resolution notes.
- **Key Endpoints:** `GET /api/alerts`, `PATCH /api/alerts/{id}/status`.
- **Frontend:** `frontend/src/components/AlertsView.jsx`.

### Module 8: Reports and Administration
- **Purpose:** Enables compliance reporting, user administration, and system-wide activity auditing.
- **Implementation:** `ReportAndAdminService` compiles detection summaries, exports tabular CSV reports (`commons-csv`) and formatted multi-section PDF reports (`OpenPDF`), exposes `ADMIN`-restricted user management (role changes and account enable/disable), and records actions across all modules in `activity_logs`.
- **Key Endpoints:** `GET /api/reports/summary`, `GET /api/reports/export/csv`, `GET /api/reports/export/pdf`, `GET /api/admin/users`, `PATCH /api/admin/users/{id}`, `GET /api/admin/activity`.
- **Frontend:** `frontend/src/components/ReportsAdminView.jsx`.

---

## 📂 Project Folder Structure

```text
Cyber Threats/
├── .gitignore
├── README.md
├── database/
│   ├── setup.sql                                  # Database creation & least-privilege GRANTs
│   └── schema.sql                                 # Reference MySQL 8 DDL (7 tables + indexes + FKs)
├── backend/
│   ├── pom.xml                                    # Maven configuration (Spring Boot 3.4.1, Java 21, Tribuo 4.3.2)
│   └── src/
│       ├── main/
│       │   ├── java/com/cyberthreats/
│       │   │   ├── CyberThreatsApplication.java   # Spring Boot entry point
│       │   │   ├── config/
│       │   │   │   └── WebConfig.java             # CORS configuration
│       │   │   ├── controller/                    # REST API controllers (9 controllers)
│       │   │   │   ├── AdminController.java
│       │   │   │   ├── AlertController.java
│       │   │   │   ├── AuthController.java
│       │   │   │   ├── DashboardController.java
│       │   │   │   ├── HealthController.java
│       │   │   │   ├── MlDetectionController.java
│       │   │   │   ├── PreprocessingController.java
│       │   │   │   ├── ReportController.java
│       │   │   │   └── TrafficController.java
│       │   │   ├── dto/                           # Request/response records (Auth, Traffic, ML, Alert)
│       │   │   ├── exception/
│       │   │   │   └── GlobalExceptionHandler.java
│       │   │   ├── model/                         # JPA entities (7 database tables)
│       │   │   │   ├── ActivityLog.java
│       │   │   │   ├── MlModelMetrics.java
│       │   │   │   ├── PreprocessingRun.java
│       │   │   │   ├── SecurityAlert.java
│       │   │   │   ├── TrafficRecord.java
│       │   │   │   ├── UploadBatch.java
│       │   │   │   └── User.java
│       │   │   ├── repository/                    # Spring Data JPA repositories (7 interfaces)
│       │   │   ├── security/                      # JWT filter, JwtService, UserDetailsService, SecurityConfig
│       │   │   └── service/                       # Business logic & Tribuo ML engine (8 services)
│       │   └── resources/
│       │       └── application.properties         # MySQL 8, JPA, multipart, and JWT configuration
│       └── test/
│           ├── java/com/cyberthreats/
│           │   └── CyberThreatsApplicationTests.java
│           └── resources/
│               └── application.properties         # H2 (MySQL mode) configuration for unit/integration tests
└── frontend/
    ├── index.html
    ├── package.json                               # React 18.3.1, Vite 5.4.11
    ├── vite.config.js                             # Dev server (:5173) & /api -> :8080 proxy
    └── src/
        ├── App.jsx                                # Sidebar SOC layout & module router
        ├── App.css                                # Dark cybersecurity SOC theme styles
        ├── index.css                              # Global CSS variables & resets
        ├── main.jsx
        ├── api/
        │   └── client.js                          # Fetch API wrapper, JWT injection, blob downloads
        └── components/                            # Views for all modules
            ├── AiDetectionView.jsx
            ├── AlertsView.jsx
            ├── AuthView.jsx
            ├── ClassificationView.jsx
            ├── DashboardView.jsx
            ├── PreprocessingView.jsx
            ├── ReportsAdminView.jsx
            └── TrafficCollectionView.jsx
```

---

## ⚙️ Prerequisites and Software Requirements

Ensure the following tools are installed on your Windows development machine:

| Requirement | Recommended Version | Notes |
| :--- | :--- | :--- |
| **Java Development Kit (JDK)** | Java `21` (or newer LTS running `--release 21`) | Required by `backend/pom.xml` (`<java.version>21</java.version>`) |
| **Apache Maven** | `3.9+` | Builds backend and runs `mvn spring-boot:run` / `mvn test` |
| **Node.js & npm** | Node `18+` or `20+` | Required for Vite and React frontend |
| **MySQL Server** | MySQL `8.0` | Local service listening on `localhost:3306` |
| **MySQL Client** | MySQL 8.0 CLI or MySQL Workbench | Used to run initial database/user setup |

---

## 🚀 Installation and Setup Instructions

Open **Windows PowerShell** and follow these steps from the project root directory (`Cyber Threats`):

### 1. Clone or Open the Repository
```powershell
cd "C:\Users\<YourUsername>\OneDrive\Desktop\Cyber Threats"
```

### 2. Install Frontend Dependencies
```powershell
cd frontend
npm install
cd ..
```

### 3. Compile Backend & Verify Dependencies
```powershell
cd backend
mvn test-compile
cd ..
```

---

## 🗄️ Database Configuration

The Spring Boot backend reads database credentials exclusively from environment variables—**never hardcode passwords in `application.properties` or commit `.env` files**.

### 1. Create Database and Application User in MySQL 8
Open **MySQL 8.0 Command Line Client** or **MySQL Workbench** as `root` (entering your `root` password interactively), create a dedicated application user (if not already created), and grant least-privilege access using [`database/setup.sql`](database/setup.sql):

```sql
CREATE DATABASE IF NOT EXISTS cyber_threats_db
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

CREATE USER IF NOT EXISTS 'cyber_threats_app'@'localhost'
  IDENTIFIED BY '<YOUR_CHOSEN_APP_PASSWORD>';

GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, REFERENCES, DROP
  ON cyber_threats_db.*
  TO 'cyber_threats_app'@'localhost';

FLUSH PRIVILEGES;
```

> [!TIP]
> Hibernate is configured with `spring.jpa.hibernate.ddl-auto=update`, so all 7 application tables are created automatically when Spring Boot starts against `cyber_threats_db`. You can also inspect the full table definitions in [`database/schema.sql`](database/schema.sql).

### 2. Environment Variables Reference

| Variable | Required | Default in `application.properties` | Description |
| :--- | :--- | :--- | :--- |
| `MYSQL_USER` | Optional | `cyber_threats_app` | MySQL application username |
| `MYSQL_PASSWORD` | **Yes (for MySQL run)** | *(empty)* | Password for `cyber_threats_app` |
| `JWT_SECRET` | Optional (Recommended in prod) | *(ephemeral random 256-bit key)* | HMAC-SHA256 signing key (`>= 32` chars) |

---

## ▶️ How to Run the Frontend and Backend

Run the backend and frontend in **two separate Windows PowerShell terminals**.

### Terminal 1 — Start the Spring Boot Backend (`http://localhost:8080`)
Prompt securely for `MYSQL_PASSWORD` in memory (avoiding plain-text command history) and start Spring Boot:

```powershell
cd "C:\Users\<YourUsername>\OneDrive\Desktop\Cyber Threats\backend"
$sec = Read-Host "Enter MYSQL_PASSWORD for cyber_threats_app" -AsSecureString
$env:MYSQL_PASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
    [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
)
mvn spring-boot:run
```

Verify backend & MySQL health in another PowerShell window:
```powershell
Invoke-RestMethod -Uri "http://localhost:8080/api/health"
```
Expected fields when MySQL authentication succeeds: `"status": "UP"` and `"database": "CONNECTED"`.

### Terminal 2 — Start the React Frontend (`http://localhost:5173`)
```powershell
cd "C:\Users\<YourUsername>\OneDrive\Desktop\Cyber Threats\frontend"
npm run dev
```

Open **`http://localhost:5173`** in your browser. Vite automatically proxies `/api/*` requests to `http://localhost:8080`.

### Running Automated Tests & Production Frontend Build
- **Backend integration tests** (uses isolated H2 in-memory MySQL mode via `backend/src/test/resources/application.properties`):
  ```powershell
  cd backend
  mvn test
  ```
- **Frontend production bundle**:
  ```powershell
  cd frontend
  npm run build
  ```

---

## 📊 Dataset Information and Official Dataset Sources

### Supported Unidirectional IP Flow Schema
The CSV importer (`TrafficCollectionService`) requires `source_ip` (or `src_ip`) and `destination_ip` (or `dst_ip`) and supports the following unidirectional flow columns:

| Column | Aliases Accepted | Description |
| :--- | :--- | :--- |
| `source_ip` | `src_ip`, `srcip`, `sourceip` | Origin IPv4/IPv6 address |
| `destination_ip` | `dst_ip`, `dstip`, `dest_ip` | Target IPv4/IPv6 address |
| `source_port` | `src_port`, `sport` | Source TCP/UDP port |
| `destination_port` | `dst_port`, `dport` | Destination service port |
| `protocol` | `proto` | Transport protocol (`TCP`, `UDP`, `ICMP`, `OTHER`) |
| `packet_count` | `packets`, `tot_fwd_pkts`, `pkts` | Total unidirectional packets |
| `byte_count` | `bytes`, `totlen_fwd_pkts` | Total unidirectional bytes |
| `duration_ms` | `duration`, `flow_duration` | Flow duration in milliseconds |
| `syn_count`, `ack_count`, `rst_count`, `fin_count` | `*_flag_count`, `*_flag_cnt` | TCP control flag counts |
| `flow_entropy` | `entropy` | Payload/packet size dispersion |
| `label` | `attack_cat`, `category` | Optional ground-truth label for supervised retraining |

A built-in sample dataset can be downloaded directly from the **IP Traffic Collection** page (`GET /api/traffic/sample-csv`).

### Official Benchmark Dataset: CIC-IDS2017
This project's unidirectional flow feature engineering and attack taxonomy (`BENIGN`, `PORT_SCAN`, `DOS_FLOOD`, `BRUTE_FORCE`, `DATA_EXFILTRATION`, `BOTNET_BEACON`) align with real-world network intrusion benchmarks such as **CIC-IDS2017**, published by the **Canadian Institute for Cybersecurity (CIC), University of New Brunswick**:

- **Official CIC-IDS2017 Dataset Page:** https://www.unb.ca/cic/datasets/ids-2017.html
- **Repository Policy:** Large raw PCAP and multi-gigabyte CSV dataset files are intentionally excluded from this Git repository to keep the repository lightweight and portable.

---

## 🔄 Application Workflow

```mermaid
flowchart LR
    A["1. Login / Register (JWT + RBAC)"] --> B["2. Upload Unidirectional IP CSV or Add Flow"]
    B --> C["3. Run Preprocessing (Impute, Deduplicate, Normalize)"]
    C --> D["4. Train / Run Tribuo Java ML Classifier"]
    D --> E{"5. Malicious Flow?"}
    E -->|"No (BENIGN)"| F["Update Normal Traffic Telemetry"]
    E -->|"Yes (Threat Category)"| G["Auto-Generate Severity Alert"]
    G --> H["6. Triage Alerts & Update Status"]
    F --> I["7. Dashboard Charts + CSV/PDF Reports"]
    H --> I
```

1. **Authenticate:** Register the initial `ADMIN` account (or an `ANALYST` account) and sign in via JWT.
2. **Collect Traffic:** Download the sample CSV (or upload a unidirectional IP CSV) on the **IP Traffic Collection** tab.
3. **Preprocess:** Run the 4-step preprocessing pipeline to impute missing values, strip duplicate flows, extract features, and normalize values.
4. **Train & Detect:** Train/evaluate the **Oracle Tribuo CART** model and run batch detection across stored records (or inspect individual flows in real time).
5. **Triage & Report:** Review auto-generated alerts by severity/status in **Alert Management**, inspect metrics on the **Security Dashboard**, and export **CSV/PDF** reports in **Reports & Admin**.

---

## 📈 Development Progress Table

> [!IMPORTANT]
> Status reflects the current state of the repository honestly—planned enhancements and final MySQL/CIC-IDS2017 evaluation runs are tracked for upcoming commits.

| Module / Milestone | Component Coverage | Current Status | Notes |
| :--- | :--- | :---: | :--- |
| **Module 1: User Authentication** | Registration, Login/Logout, BCrypt, JWT, RBAC | 🟢 Implemented | Tested via H2 MockMvc; live MySQL verification in progress |
| **Module 2: Security Dashboard** | KPI metrics, SVG Donut/Bar charts, Alerts feed | 🟢 Implemented | Connected to `/api/dashboard/summary` |
| **Module 3: IP Traffic Collection** | CSV upload, validation, batch history, sample CSV | 🟢 Implemented | Supports header aliases & manual single-flow creation |
| **Module 4: Traffic Preprocessing** | Imputation, deduplication, feature extraction, normalization | 🟢 Implemented | Persists `PreprocessingRun` metrics |
| **Module 5: AI-Based Threat Detection** | Oracle Tribuo 4.3.2 CART model + Spring Boot integration | 🟡 In Progress | Core Tribuo pipeline works; full CIC-IDS2017 dataset training & benchmarking scheduled next week |
| **Module 6: Threat Classification** | 6 threat categories, confidence scores, single-flow predictor | 🟢 Implemented | Real-time probability breakdown supported |
| **Module 7: Alert Management** | Auto-alerts, severity ranking, search/filter, status triage | 🟢 Implemented | Supports `OPEN`, `INVESTIGATING`, `RESOLVED`, `FALSE_POSITIVE` |
| **Module 8: Reports & Administration** | CSV/OpenPDF exports, user admin, activity audit logs | 🟢 Implemented | `ADMIN`-gated user controls active |
| **Live MySQL 8 E2E & CIC-IDS2017 Validation** | Full-dataset MySQL persistence & benchmark metrics | 🟡 In Progress | Planned for next milestone upload |
| **Live Packet Capture (PCAP / NetFlow)** | Streaming network interface collector | ⚪ Planned | Future enhancement |

---

## 🔮 Future Enhancements

- **Direct CIC-IDS2017 Full-Corpus Training Pipeline:** Streamlined ingestion and offline model serialization (`Model<Label>` persistence) trained on full CIC-IDS2017 unidirectional forward-flow subsets.
- **Multi-Algorithm Comparison:** Side-by-side benchmarking in Tribuo comparing `CARTClassificationTrainer`, Random Forest ensembles, and `LinearSGDTrainer` (`LogMulticlass`).
- **Live Packet / NetFlow Collector:** Scheduled or socket-based ingestion of live unidirectional NetFlow v9 / IPFIX / PCAP streams.
- **Threat Intelligence Enrichment:** GeoIP lookup and IP reputation correlation for external source addresses.
- **Containerization:** Docker Compose setup for Spring Boot, React/Nginx, and MySQL 8.

---

## 🔐 Security Considerations

- **No Hardcoded Credentials:** Database credentials (`MYSQL_USER`, `MYSQL_PASSWORD`) and signing keys (`JWT_SECRET`) are injected strictly via environment variables.
- **Least-Privilege Database Access:** The application connects as `cyber_threats_app`@`localhost` with permissions restricted to `cyber_threats_db.*` rather than MySQL `root`.
- **Password & Token Security:** User passwords are hashed with **BCrypt**, API access uses stateless signed **JWT** bearer tokens, and `.env` files are excluded in `.gitignore`.
- **Input & Upload Validation:** Jakarta Bean Validation (`@Valid`) enforces field constraints, CSV uploads enforce `.csv` extension and `25MB` limits, and `GlobalExceptionHandler` sanitizes error responses.

---

## 🤝 Contribution Guidelines

1. **Fork** the repository and create a feature branch:
   ```powershell
   git checkout -b feature/your-module-improvement
   ```
2. **Follow clean coding standards:** Keep passwords/secrets out of commits, preserve existing API contracts, and add JUnit/MockMvc tests for new backend features.
3. **Verify before pushing:**
   ```powershell
   cd backend; mvn test
   cd ../frontend; npm run build
   ```
4. **Open a Pull Request** describing your changes clearly.

---

## 📜 License Information

This project is developed for academic and research purposes. License terms (such as MIT or Academic Open Source) can be finalized by adding a `LICENSE` file to the repository root before public release.

---

## 👨‍💻 Project Information

- **Project Title:** AI-Based Detection of Cyber Threats in Unidirectional IP Traffic
- **Application Name:** CyberShield AI
- **Architecture:** Java 21 + Spring Boot 3.4.1 + Oracle Tribuo 4.3.2 + React 18 + MySQL 8
- **Local Development URLs:**
  - Frontend: `http://localhost:5173`
  - Backend API: `http://localhost:8080`
  - Health Endpoint: `http://localhost:8080/api/health`
