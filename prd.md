# ThreatForge

# ThreatForge

Title:
ThreatForge

Background:
A mid-sized fintech startup recently onboarded a new fraud detection module powered by AI, but its real-time alerting system is generating false positives due to inconsistent threat signals across multiple data sources. The system lacks a way to reconcile conflicting intelligence from internal transaction logs and external threat feeds, leading to unnecessary customer escalations and compliance risks.

Problem Statement:
Your team must build a real-time threat reconciliation engine that ingests transaction anomalies and external threat intelligence, applies explainable AI to assess credibility, and generates a unified risk score within 6 hours. The system must detect and resolve conflicts between internal and external signals, ensuring only high-confidence alerts are escalated to human analysts. Failure to do so risks operational inefficiency and regulatory penalties.

Scope:
Build a threat intelligence reconciliation engine that fuses internal and external signals using explainable AI and secure cloud infrastructure. Exclude long-term model training, full-scale deployment, or integration with legacy fraud systems.

MVP Scope:
- Ingest two data streams: internal transaction logs (mocked) and external threat feeds (mocked)
- Apply a lightweight AI-ML model to evaluate signal credibility
- Fuse signals using a conflict resolution algorithm
- Generate a unified risk score with explainability
- Deploy on a cloud platform with secure authentication
- Expose a REST endpoint to return the reconciled alert

Advanced/Bonus Scope:
- Add a gen-ai component to generate human-readable explanations for conflicting signals
- Implement a simple dashboard to visualize reconciliation decisions
- Integrate with a mock SOC tool via webhook

Functional Requirements:
- Accept two real-time data streams: internal transaction logs and external threat feeds
- Apply an AI-ML model to assess signal credibility based on historical accuracy
- Detect and resolve conflicts between internal and external signals
- Generate a unified risk score with confidence level
- Provide explainability for the final decision using gen-ai prompts
- Secure all endpoints with IAM-based access control
- Deploy the system on a cloud platform with minimal configuration
- Expose a REST endpoint to retrieve the reconciled alert

Non-Functional Requirements:
- End-to-end latency < 2 seconds for reconciliation
- 95% uptime during 6-hour demo window
- All data flows encrypted in transit and at rest
- System handles 10 concurrent requests without degradation
- All alerts include a verifiable audit trail

Constraints:
- Must be completed within 6 hours of coding
- No external API calls to live threat intelligence feeds
- All data must be mocked or synthetic
- No model retraining or fine-tuning allowed
- System must be deployable on a cloud platform
- All endpoints must be secured using IAM principles

Deliverables:
- Deployed cloud instance with running service
- Working REST endpoint returning reconciled alerts
- Documentation explaining reconciliation logic
- Demo video showing conflict resolution in action
- Audit log of all decisions made during demo
