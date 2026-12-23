# Project Aegis & Bilanx — Canonical Applet & Endpoint Registry

## 1. Spanner Applet Registry (`aegis_knowledge_base.json`)

```json
{
  "applets": [
    {
      "name": "PROJECT BILANX / EIDAS-NODE 1.",
      "description": "High-tech Digital Age-Verification & Compliance Dashboard built to resolve the 80% distance check failure rate highlighted by the European Commission.",
      "source": {
        "sourceType": "SPANNER",
        "spanner": { "id": "37913519-1462-4c2a-9caa-23d2bd2cfb12" }
      },
      "runtimeType": 1,
      "firstAccessTime": "2026-06-06T00:04:36.119053Z",
      "lastAccessTime": "2026-07-14T18:02:43.766966Z"
    },
    {
      "name": "DK-SVS Business Plan",
      "description": "An institutional-grade interactive business plan and macroeconomic analysis viewer for the Dual-Key Sovereign Validation System (DK-SVS), featuring detailed cryptographic breakdowns, tax gap visualizations, and an interactive treasury yield simulator.",
      "source": {
        "sourceType": "SPANNER",
        "spanner": { "id": "e1aaea19-68c7-4787-a2de-8a90813b1695" }
      },
      "firstAccessTime": "2026-06-18T16:03:58.056428Z",
      "lastAccessTime": "2026-07-13T14:00:24.158324Z"
    },
    {
      "name": "BILANX OECD EVALUATION RESULT",
      "description": "Interactive executive dashboard showcasing state-level OECD evaluation metrics, multi-agent strategic compliance audits, and Project Aegis integration details.",
      "source": {
        "sourceType": "SPANNER",
        "spanner": { "id": "4133c03e-5954-489d-8795-92e00dbda2cb" }
      },
      "runtimeType": 1,
      "firstAccessTime": "2026-06-13T21:24:59.450765Z",
      "lastAccessTime": "2026-07-10T11:34:32.082262Z"
    },
    {
      "name": "PMI / BAT SOVEREIGN HUB",
      "description": "Enterprise compliance portfolio showcase and dual-pane screening terminal tracking novel tobacco/nicotine litigation files and public affairs sovereign claims.",
      "source": {
        "sourceType": "SPANNER",
        "spanner": { "id": "b7c97de6-c018-49c6-86b3-3d3fe17b4c73" }
      },
      "runtimeType": 1,
      "firstAccessTime": "2026-06-06T17:09:44.458435Z",
      "lastAccessTime": "2026-07-06T09:12:37.853155Z"
    },
    {
      "name": "AEGIS CORE / LEGACY SANDBOX",
      "description": "Foundational Project Aegis workspace applet.",
      "source": {
        "sourceType": "SPANNER",
        "spanner": { "id": "ace1387e-22ec-4f68-a882-a3c033ef1ff6" }
      },
      "firstAccessTime": "2026-04-19T00:05:22.368854Z",
      "lastAccessTime": "2026-06-15T19:15:56.976402Z"
    }
  ]
}
```

## 2. Live Production & Source Endpoints (Nov 2026)

| Asset | URL / Identifier | Notes |
| :--- | :--- | :--- |
| **Live Pilot Node (Fly.io `fra`)** | `https://eidas-node-1-2026-10-02-ed220-black-water-1048.fly.dev/` | Active deployment with 1 GB encrypted durable volume (`bilanx_data` -> `/app/data`). |
| **Bilanx Core Sandbox** | `https://bilanx.fly.dev/` | Primary Bilanx sandbox domain. |
| **GitHub Repository** | `https://github.com/palabong/-EIDAS-NODE-1.-2026-10-02-ed220` | Branch `main` (head `1b9982f`), Secret Scanning & Push Protection enabled. |
| **Legacy AI Studio Applet** | `https://ai.studio/apps/37913519-1462-4c2a-9caa-23d2bd2cfb12` | Historical Spanner applet reference. |
