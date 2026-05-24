"""
generate_mercury_data.py
Generates structured datasets for the Mercury IT ransomware attack
(November 2022) — NZ's most significant supply chain cyber incident.

A 25-person Wellington MSP was hit by LockBit ransomware, cascading
to the Ministry of Justice, Health NZ, 6 health regulatory boards,
Accuro (34,000 members), BusinessNZ, and NZ National Nurses Association.

All facts from public reporting: OPC, NCSC, Ministry of Justice,
NZ Herald, The Record, SecurityWeek, CPO Magazine.
"""

import json, csv, os

OUTPUT_DIR = "data"
os.makedirs(OUTPUT_DIR, exist_ok=True)

BREACH_PROFILE = {
    "target": "Mercury IT",
    "type": "Managed Service Provider (MSP)",
    "location": "Wellington and Auckland, NZ",
    "employees": 25,
    "services": ["IT infrastructure", "Telecoms", "Cybersecurity consulting", "Tech support"],
    "ransomware_group": "LockBit",
    "data_claimed_tb": 500,
    "breach_date": "2022-11-30",
    "disclosure_date": "2022-12-06",
    "attack_type": "Supply chain ransomware — MSP compromise cascading to downstream clients",
    "response_led_by": "NCSC (GCSB), supported by CERT NZ and NZ Police",
}

AFFECTED_ORGANISATIONS = [
    {"org": "Ministry of Justice", "type": "Government", "sector": "Justice",
     "data_affected": "14,500 coronial files (body transportation); 4,000 post-mortem examinations (March 2020 – Nov 2022)",
     "sensitivity": "Highly Sensitive", "users_affected": None, "critical": True},
    {"org": "Te Whatu Ora (Health NZ)", "type": "Government", "sector": "Health",
     "data_affected": "8,500 bereavement care records; 5,500 cardiac inherited disease registry records",
     "sensitivity": "Highly Sensitive", "users_affected": 14000, "critical": True},
    {"org": "Accuro Health Insurance", "type": "Private", "sector": "Health Insurance",
     "data_affected": "Member personal data, health claims — 34,000 members",
     "sensitivity": "Sensitive", "users_affected": 34000, "critical": True},
    {"org": "BusinessNZ", "type": "Private", "sector": "Business Advocacy",
     "data_affected": "Organisational data, member information",
     "sensitivity": "Confidential", "users_affected": None, "critical": False},
    {"org": "NZ National Nurses Association", "type": "Private", "sector": "Health Workforce",
     "data_affected": "Member records, professional data",
     "sensitivity": "Personal Information", "users_affected": None, "critical": False},
    {"org": "Optometrists & Dispensing Opticians Board", "type": "Regulatory", "sector": "Health Regulation",
     "data_affected": "Practitioner registration data, complaints",
     "sensitivity": "Confidential", "users_affected": None, "critical": False},
    {"org": "Chiropractic Board", "type": "Regulatory", "sector": "Health Regulation",
     "data_affected": "Practitioner registration data",
     "sensitivity": "Confidential", "users_affected": None, "critical": False},
    {"org": "Podiatrists Board", "type": "Regulatory", "sector": "Health Regulation",
     "data_affected": "Practitioner registration data",
     "sensitivity": "Confidential", "users_affected": None, "critical": False},
    {"org": "NZ Psychologists Board", "type": "Regulatory", "sector": "Health Regulation",
     "data_affected": "Practitioner registration data, potentially complaint records",
     "sensitivity": "Sensitive", "users_affected": None, "critical": False},
    {"org": "Dietitians Board", "type": "Regulatory", "sector": "Health Regulation",
     "data_affected": "Practitioner registration data",
     "sensitivity": "Confidential", "users_affected": None, "critical": False},
    {"org": "Physiotherapy Board", "type": "Regulatory", "sector": "Health Regulation",
     "data_affected": "Practitioner registration data",
     "sensitivity": "Confidential", "users_affected": None, "critical": False},
]

TIMELINE = [
    ("2022-11-30", "Mercury IT detects unauthorised access to server environment", "Detection", "Mercury IT"),
    ("2022-11-30", "External specialist hired; NCSC and NZ Police notified", "Response", "Mercury IT"),
    ("2022-11-30", "Privacy Commissioner notified of cyber security attack", "Notification", "Mercury IT"),
    ("2022-12-01", "Accuro notifies 34,000 members of third-party incident", "Disclosure", "Accuro"),
    ("2022-12-01", "Accuro confirms core systems inaccessible but no evidence of data compromise", "Assessment", "Accuro"),
    ("2022-12-06", "Privacy Commissioner publicly confirms ransomware attack on Mercury IT", "Disclosure", "OPC"),
    ("2022-12-06", "Ministry of Justice confirms 14,500 coronial files and 4,000 post-mortems affected", "Disclosure", "MoJ"),
    ("2022-12-06", "Health NZ confirms 8,500 bereavement + 5,500 cardiac registry records affected", "Disclosure", "Health NZ"),
    ("2022-12-06", "Six health regulatory boards confirmed affected", "Disclosure", "Health NZ"),
    ("2022-12-06", "Privacy Commissioner announces compliance investigation", "Regulatory", "OPC"),
    ("2022-12-06", "BusinessNZ and NZ National Nurses Association confirmed affected", "Disclosure", "Various"),
    ("2022-12-07", "NCSC confirms leading response with CERT NZ and NZ Police support", "Response", "NCSC"),
    ("2022-12-20", "LockBit ransomware group claims responsibility; 500TB data alleged", "Attribution", "LockBit"),
    ("2023-01-15", "OPC compliance investigation formally opened", "Regulatory", "OPC"),
    ("2023-06-01", "Remediation and system restoration ongoing for affected organisations", "Recovery", "Various"),
]

SUPPLY_CHAIN_RISK_FACTORS = [
    {"factor": "Single small MSP hosting critical government data",
     "iso_control": "A.5.19 — Information security in supplier relationships",
     "risk_level": "Critical",
     "lesson": "Government agencies outsourced to a 25-person company without adequate security assurance"},
    {"factor": "No evidence of security audit or certification of MSP",
     "iso_control": "A.5.20 — Addressing information security within supplier agreements",
     "risk_level": "Critical",
     "lesson": "No requirement for ISO 27001 or equivalent before entrusting sensitive data"},
    {"factor": "Coronial and post-mortem data stored on third-party infrastructure",
     "iso_control": "A.5.21 — Managing information security in the ICT supply chain",
     "risk_level": "Critical",
     "lesson": "Some of NZ's most sensitive data (deceased persons, cause of death) held by a small private company"},
    {"factor": "Multiple government agencies dependent on same single MSP",
     "iso_control": "A.5.22 — Monitoring, review and change management of supplier services",
     "risk_level": "High",
     "lesson": "Concentration risk: one MSP failure cascaded to 11+ organisations simultaneously"},
    {"factor": "Health regulatory boards hosted alongside government agencies",
     "iso_control": "A.8.22 — Network segmentation",
     "risk_level": "High",
     "lesson": "No evidence of logical separation between clients on shared infrastructure"},
    {"factor": "No mandatory incident reporting from MSP to downstream clients",
     "iso_control": "A.5.24 — Information security incident management planning",
     "risk_level": "High",
     "lesson": "Accuro learned of impact independently; no structured cascade notification protocol"},
    {"factor": "Ransomware gang (LockBit) specifically targeting MSPs as force multipliers",
     "iso_control": "A.5.7 — Threat intelligence",
     "risk_level": "High",
     "lesson": "MSP compromise is a known attack pattern; LockBit had publicly stated MSPs as targets"},
    {"factor": "No business continuity plan for MSP failure across government clients",
     "iso_control": "A.5.29 — Information security during disruption",
     "risk_level": "High",
     "lesson": "Ministry of Justice lost access to coronial files with no fallback system"},
]

IMPACT_METRICS = [
    {"metric": "Organisations directly affected", "value": "11+", "category": "Scale"},
    {"metric": "Government agencies impacted", "value": "2 (MoJ, Health NZ)", "category": "Scale"},
    {"metric": "Health regulatory boards disrupted", "value": "6", "category": "Scale"},
    {"metric": "Coronial files inaccessible", "value": "14,500", "category": "Data"},
    {"metric": "Post-mortem examination records inaccessible", "value": "4,000", "category": "Data"},
    {"metric": "Bereavement care records inaccessible", "value": "8,500", "category": "Data"},
    {"metric": "Cardiac disease registry records inaccessible", "value": "5,500", "category": "Data"},
    {"metric": "Accuro members potentially affected", "value": "34,000", "category": "Individuals"},
    {"metric": "Data claimed by LockBit", "value": "500 TB", "category": "Scale"},
    {"metric": "Mercury IT employees", "value": "25", "category": "Context"},
    {"metric": "Downstream organisations per MSP employee", "value": "0.44 orgs/employee", "category": "Concentration"},
]

def save_json(data, filename):
    with open(os.path.join(OUTPUT_DIR, filename), "w") as f:
        json.dump(data, f, indent=2)
    print(f"  ✓ data/{filename}")

def save_csv(data, filename):
    if not data: return
    with open(os.path.join(OUTPUT_DIR, filename), "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=data[0].keys())
        writer.writeheader()
        writer.writerows(data)
    print(f"  ✓ data/{filename}")

def save_timeline():
    with open(os.path.join(OUTPUT_DIR, "timeline.csv"), "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["date", "event", "category", "actor"])
        writer.writerows(TIMELINE)
    print(f"  ✓ data/timeline.csv")

def main():
    print("Generating Mercury IT breach datasets...")
    save_json(BREACH_PROFILE, "breach_profile.json")
    save_csv(AFFECTED_ORGANISATIONS, "affected_organisations.csv")
    save_timeline()
    save_csv(SUPPLY_CHAIN_RISK_FACTORS, "supply_chain_risks.csv")
    save_csv(IMPACT_METRICS, "impact_metrics.csv")
    print(f"\nGenerated 5 datasets")

if __name__ == "__main__":
    main()
