# 🔗 Mercury IT Supply Chain Breach — When 25 People Hold the Keys to Government

### LockBit Ransomware. One MSP. 11+ NZ Organisations Down.

<p align="center">
  <img src="output/01_cascade_diagram.png" width="700" alt="Supply Chain Cascade">
</p>

*A 25-person Wellington MSP was hit by LockBit. The Ministry of Justice lost access to 14,500 coronial files. Health NZ lost 8,500 bereavement records. Six health regulatory boards went dark. All at once.*

---

## Problem

In November 2022, Mercury IT — a managed service provider with 25 employees in Wellington — was hit by LockBit ransomware. Because Mercury IT hosted data and systems for multiple government agencies and private organisations, the attack cascaded downstream to 11+ organisations simultaneously, making it NZ's most significant supply chain cyber incident.

The most sensitive data rendered inaccessible included coronial files documenting the transportation of deceased persons, post-mortem examination records, a cardiac inherited disease registry, and the health records of 34,000 insurance members. The Privacy Commissioner opened a compliance investigation — the second such investigation in NZ history at that point.

This repository analyzes the breach as a **supply chain cybersecurity case study**, maps the risk factors to ISO 27001:2022, and asks the question NZ government procurement should have asked before contracting Mercury IT: *what happens if this vendor is compromised?*

---

## Affected Organisations

| Organisation | Type | Data Affected | Critical |
|---|---|---|---|
| **Ministry of Justice** | Government | 14,500 coronial files; 4,000 post-mortem records | ✓ |
| **Te Whatu Ora (Health NZ)** | Government | 8,500 bereavement records; 5,500 cardiac registry | ✓ |
| **Accuro Health Insurance** | Private | 34,000 member records, health claims | ✓ |
| BusinessNZ | Private | Organisational and member data | |
| NZ National Nurses Association | Private | Member records | |
| Optometrists & Dispensing Opticians Board | Regulatory | Practitioner registrations | |
| Chiropractic Board | Regulatory | Practitioner registrations | |
| Podiatrists Board | Regulatory | Practitioner registrations | |
| NZ Psychologists Board | Regulatory | Practitioner registrations, complaints | |
| Dietitians Board | Regulatory | Practitioner registrations | |
| Physiotherapy Board | Regulatory | Practitioner registrations | |

---

## Key Findings

```
THE CONCENTRATION PROBLEM
══════════════════════════════════════════════════════
  Mercury IT employees               : 25
  Downstream organisations           : 11+
  Government agencies affected        : 2
  Health regulatory boards disrupted  : 6
  Ratio                               : 1 MSP failure = 11+ orgs down

THE SENSITIVE DATA PROBLEM
══════════════════════════════════════════════════════
  Coronial files (deceased transport) : 14,500
  Post-mortem examinations            : 4,000
  Bereavement care records            : 8,500
  Cardiac disease registry            : 5,500
  Health insurance members            : 34,000
  LockBit data claim                  : 500 TB

THE PROCUREMENT PROBLEM
══════════════════════════════════════════════════════
  No public evidence Mercury IT held ISO 27001 or
  equivalent certification. No public evidence of
  regular penetration testing. No evidence of business
  continuity planning for MSP failure. Government
  agencies entrusted coronial and health data to a
  25-person company with a one-page website.
```

---

## Charts

### 1. Supply Chain Cascade
<img src="output/01_cascade_diagram.png" width="700">

### 2. Sensitive Records Made Inaccessible
<img src="output/02_data_impact.png" width="700">

### 3. Organisations by Type
<img src="output/03_org_breakdown.png" width="400">

### 4. Supply Chain Risk Factors (ISO 27001 Mapped)
<img src="output/04_supply_chain_risks.png" width="700">

### 5. Concentration Risk
<img src="output/05_concentration_risk.png" width="700">

### 6. Breach Timeline
<img src="output/06_timeline.png" width="700">

### 7. ISO 27001 Controls That Should Have Prevented This
<img src="output/07_iso_controls.png" width="700">

---

## Supply Chain Risk Factors — ISO 27001:2022

| Risk Factor | ISO Control | Level |
|---|---|---|
| Single small MSP hosting critical government data | A.5.19 | Critical |
| No security audit or certification requirement for MSP | A.5.20 | Critical |
| Coronial and post-mortem data on third-party infrastructure | A.5.21 | Critical |
| Multiple government agencies on same single MSP | A.5.22 | High |
| No network segmentation between MSP clients | A.8.22 | High |
| No structured cascade notification from MSP to clients | A.5.24 | High |
| LockBit known to target MSPs — no threat intelligence applied | A.5.7 | High |
| No business continuity plan for MSP failure | A.5.29 | High |

---

## Lessons for NZ Government Procurement

1. **Require security certification for IT vendors handling sensitive data.** ISO 27001, SOC 2, or equivalent — before contract award, not after a breach.

2. **Assess vendor concentration risk.** If multiple agencies share the same MSP, the risk is correlated. One failure takes everything down.

3. **Mandate business continuity testing.** Ask the question before contracting: *what happens if this vendor is offline for 30 days?*

4. **Segment client environments.** The Ministry of Justice and a Dietitians Board should not be on the same flat infrastructure.

5. **Treat MSPs as critical infrastructure.** A 25-person MSP holding coronial files is functionally critical infrastructure, even if it doesn't look like it on an organisational chart.

---

## How to Run

```bash
git clone https://github.com/[your-username]/mercury-it-breach-analysis.git
cd mercury-it-breach-analysis
pip install -r requirements.txt
python generate_mercury_data.py
python analyze_mercury_breach.py
```

---

## Sources

- [OPC — Statement on Mercury IT ransomware attack (Dec 2022)](https://www.scoop.co.nz/stories/AK2212/S00115/privacy-commissioner-considers-action-on-ransomware-attack.htm)
- [NZ Herald — Privacy Commissioner investigation (Dec 2022)](https://www.nzherald.co.nz/business/spreading-cyberattacks-privacy-commissioner-opening-investigation-into-wellingtons-mercury-it/SL5KSANTGBHCNEWC7G77VKU3XU/)
- [The Record — Multiple NZ government departments affected (Dec 2022)](https://therecord.media/multiple-government-departments-in-new-zealand-affected-by-ransomware-attack-on-it-provider)
- [SecurityWeek — NZ Government hit by ransomware (Dec 2022)](https://www.securityweek.com/new-zealand-government-hit-ransomware-attack-it-provider/)
- [CPO Magazine — Small MSP disrupts government agencies (Dec 2022)](https://www.cpomagazine.com/cyber-security/a-ransomware-attack-on-a-small-managed-it-provider-disrupts-government-agencies-in-new-zealand/)
- [Infosecurity Magazine — OPC investigation (Dec 2022)](https://www.infosecurity-magazine.com/news/nz-privacy-commissioner/)
- [Rothbury — Case study: Lessons from Mercury IT (Feb 2023)](https://www.rothbury.co.nz/resources-support/client-newsletters/full-cover-february-2023/case-study-lessons-from-ransomware-attack-on-mercury-it/)
- [BreachSense — Mercury IT breach record](https://www.breachsense.com/breaches/mercury-it-data-breach/)

---

*Created by [Your Name] — Philippine lawyer and cybersecurity analyst based in Palmerston North, NZ.*
