"""
analyze_mercury_breach.py
Analyzes the Mercury IT ransomware attack (Nov 2022) as a supply chain
cybersecurity case study — a 25-person MSP took down the NZ Ministry
of Justice and Health NZ simultaneously.
"""

import os, json
import pandas as pd
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import matplotlib.dates as mdates
import numpy as np

DATA_DIR = "data"
OUTPUT_DIR = "output"
os.makedirs(OUTPUT_DIR, exist_ok=True)

def load_data():
    with open(os.path.join(DATA_DIR, "breach_profile.json")) as f:
        profile = json.load(f)
    orgs = pd.read_csv(os.path.join(DATA_DIR, "affected_organisations.csv"))
    timeline = pd.read_csv(os.path.join(DATA_DIR, "timeline.csv"), parse_dates=["date"])
    risks = pd.read_csv(os.path.join(DATA_DIR, "supply_chain_risks.csv"))
    metrics = pd.read_csv(os.path.join(DATA_DIR, "impact_metrics.csv"))
    return profile, orgs, timeline, risks, metrics

def set_style():
    plt.rcParams.update({
        "figure.facecolor": "#0d1117", "axes.facecolor": "#161b22",
        "axes.edgecolor": "#30363d", "axes.labelcolor": "#c9d1d9",
        "text.color": "#c9d1d9", "xtick.color": "#8b949e",
        "ytick.color": "#8b949e", "grid.color": "#21262d", "font.size": 10,
    })

# ── CHARTS ──────────────────────────────────────────────────

def plot_cascade_diagram(orgs):
    """Show the supply chain cascade from Mercury IT to all downstream orgs."""
    fig, ax = plt.subplots(figsize=(12, 9))
    ax.set_xlim(-1, 11); ax.set_ylim(-1, 12); ax.axis("off")
    ax.set_title("Supply Chain Cascade — One MSP, 11+ Organisations Compromised",
                 fontweight="bold", fontsize=14, pad=15)

    # Mercury IT (centre top)
    ax.add_patch(mpatches.FancyBboxPatch((4, 10), 3, 1.2, boxstyle="round,pad=0.2",
                 facecolor="#e74c3c", edgecolor="#c0392b", linewidth=2))
    ax.text(5.5, 10.6, "Mercury IT\n(25 employees)", ha="center", va="center",
            fontsize=11, fontweight="bold", color="white")

    # LockBit arrow
    ax.annotate("LockBit\nRansomware", xy=(5.5, 11.2), xytext=(5.5, 11.8),
                fontsize=9, ha="center", color="#e74c3c", fontweight="bold",
                arrowprops=dict(arrowstyle="->", color="#e74c3c", lw=2))

    type_colors = {"Government": "#e67e22", "Private": "#3498db", "Regulatory": "#9b59b6"}
    positions = [
        (0.5, 7.5), (3.5, 7.5),  # Gov
        (6.5, 7.5), (9, 7.5),    # Private
        (0, 4.5), (2, 4.5), (4, 4.5),  # Regulatory row 1
        (6, 4.5), (8, 4.5), (10, 4.5), # Regulatory row 2
        (4, 2),  # Extra
    ]

    for i, (_, row) in enumerate(orgs.iterrows()):
        if i >= len(positions): break
        x, y = positions[i]
        color = type_colors.get(row["type"], "#999")
        critical = row["critical"]
        edge = "#e74c3c" if critical else "#30363d"
        lw = 2.5 if critical else 1

        ax.add_patch(mpatches.FancyBboxPatch((x, y), 2.2, 1.2, boxstyle="round,pad=0.15",
                     facecolor=color, edgecolor=edge, linewidth=lw, alpha=0.85))
        name = row["org"]
        if len(name) > 22:
            parts = name.split(" ", 2)
            name = parts[0] + " " + parts[1] + "\n" + " ".join(parts[2:]) if len(parts) > 2 else name
        ax.text(x + 1.1, y + 0.6, name[:30], ha="center", va="center",
                fontsize=7, fontweight="bold", color="white")

        # Draw connection line from Mercury IT
        ax.plot([5.5, x + 1.1], [10, y + 1.2], "-", color="#555", alpha=0.4, linewidth=1)

    legend_patches = [mpatches.Patch(color=c, label=l) for l, c in type_colors.items()]
    ax.legend(handles=legend_patches, loc="lower right", fontsize=9, framealpha=0.7, facecolor="#161b22")
    plt.tight_layout()
    plt.savefig(os.path.join(OUTPUT_DIR, "01_cascade_diagram.png"), dpi=150)
    plt.close()

def plot_data_impact(metrics):
    """Bar chart of records affected by type."""
    data_metrics = metrics[metrics["category"] == "Data"].copy()
    fig, ax = plt.subplots(figsize=(10, 5))
    values = [int(v.replace(",", "")) for v in data_metrics["value"]]
    colors = ["#e74c3c", "#c0392b", "#e67e22", "#f39c12"]
    ax.barh(data_metrics["metric"], values, color=colors[:len(values)],
            edgecolor="#0d1117", linewidth=0.5)
    ax.set_xlabel("Number of Records")
    ax.set_title("Sensitive Records Made Inaccessible by Ransomware",
                 fontweight="bold", fontsize=13)
    ax.grid(axis="x", alpha=0.2)
    total = sum(values)
    ax.text(0.95, 0.05, f"Total: {total:,} records", transform=ax.transAxes,
            fontsize=12, color="#e74c3c", fontweight="bold", ha="right")
    plt.tight_layout()
    plt.savefig(os.path.join(OUTPUT_DIR, "02_data_impact.png"), dpi=150)
    plt.close()

def plot_org_type_breakdown(orgs):
    """Pie chart of affected organisations by type."""
    fig, ax = plt.subplots(figsize=(7, 7))
    type_counts = orgs["type"].value_counts()
    colors = {"Government": "#e67e22", "Private": "#3498db", "Regulatory": "#9b59b6"}
    ax.pie(type_counts.values, labels=type_counts.index, autopct="%1.0f%%",
           colors=[colors.get(t, "#999") for t in type_counts.index],
           startangle=90, wedgeprops={"edgecolor": "#0d1117", "linewidth": 2},
           textprops={"fontsize": 11, "color": "#c9d1d9"})
    ax.set_title("Affected Organisations by Type", fontweight="bold", fontsize=13)
    plt.tight_layout()
    plt.savefig(os.path.join(OUTPUT_DIR, "03_org_breakdown.png"), dpi=150)
    plt.close()

def plot_supply_chain_risks(risks):
    """Risk severity chart."""
    fig, ax = plt.subplots(figsize=(11, 6))
    sev_colors = {"Critical": "#e74c3c", "High": "#e67e22"}
    colors = [sev_colors.get(s, "#999") for s in risks["risk_level"]]
    labels = [f[:55] + "..." if len(f) > 55 else f for f in risks["factor"]]
    severity_vals = [3 if s == "Critical" else 2 for s in risks["risk_level"]]
    ax.barh(labels, severity_vals, color=colors, edgecolor="#0d1117", linewidth=0.5)
    ax.set_xlabel("Risk Severity")
    ax.set_xticks([1, 2, 3]); ax.set_xticklabels(["Medium", "High", "Critical"])
    ax.set_title("Supply Chain Risk Factors — ISO 27001:2022 Mapped",
                 fontweight="bold", fontsize=13)
    ax.grid(axis="x", alpha=0.2)
    plt.tight_layout()
    plt.savefig(os.path.join(OUTPUT_DIR, "04_supply_chain_risks.png"), dpi=150)
    plt.close()

def plot_concentration_risk():
    """Visual showing the absurd ratio: 25 employees protecting 11+ orgs."""
    fig, ax = plt.subplots(figsize=(10, 5))
    categories = ["Mercury IT\nEmployees", "Government\nAgencies", "Health Regulatory\nBoards",
                   "Private Sector\nOrgs", "Total\nOrganisations"]
    values = [25, 2, 6, 3, 11]
    colors = ["#2980b9", "#e67e22", "#9b59b6", "#3498db", "#e74c3c"]
    ax.bar(categories, values, color=colors, edgecolor="#0d1117", linewidth=0.5, width=0.6)
    for i, v in enumerate(values):
        ax.text(i, v + 0.5, str(v), ha="center", fontsize=14, fontweight="bold", color="#c9d1d9")
    ax.set_title("Concentration Risk — 25 People Responsible for 11+ Organisations' Data",
                 fontweight="bold", fontsize=13)
    ax.set_ylabel("Count")
    ax.grid(axis="y", alpha=0.2)
    plt.tight_layout()
    plt.savefig(os.path.join(OUTPUT_DIR, "05_concentration_risk.png"), dpi=150)
    plt.close()

def plot_timeline(timeline):
    """Event timeline."""
    fig, ax = plt.subplots(figsize=(14, 7))
    cat_colors = {"Detection": "#3498db", "Response": "#2ecc71", "Notification": "#8e44ad",
                  "Disclosure": "#e67e22", "Assessment": "#1abc9c", "Regulatory": "#c0392b",
                  "Attribution": "#e74c3c", "Recovery": "#27ae60"}
    for i, (_, row) in enumerate(timeline.iterrows()):
        color = cat_colors.get(row["category"], "#999")
        ax.plot(row["date"], i, "o", color=color, markersize=9, zorder=5)
        ax.text(row["date"], i, f"  {row['event'][:70]}", va="center", fontsize=7, color="#c9d1d9")
    ax.set_yticks([])
    ax.set_title("Mercury IT Breach Timeline — November 2022 to Mid-2023",
                 fontweight="bold", fontsize=13)
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%d %b %Y"))
    ax.invert_yaxis(); ax.grid(axis="x", alpha=0.2)
    plt.tight_layout()
    plt.savefig(os.path.join(OUTPUT_DIR, "06_timeline.png"), dpi=150)
    plt.close()

def plot_iso_controls_failed(risks):
    """ISO controls that failed."""
    fig, ax = plt.subplots(figsize=(10, 5))
    controls = risks["iso_control"].str.split(" — ").str[0]
    ax.barh(controls, range(len(controls), 0, -1), color="#2980b9", edgecolor="#0d1117")
    ax.set_xlabel("Priority (higher = more critical)")
    ax.set_title("ISO 27001:2022 Controls That Should Have Prevented This",
                 fontweight="bold", fontsize=13)
    ax.grid(axis="x", alpha=0.2)
    plt.tight_layout()
    plt.savefig(os.path.join(OUTPUT_DIR, "07_iso_controls.png"), dpi=150)
    plt.close()

# ── REPORT ──────────────────────────────────────────────────

def print_report(profile, orgs, risks):
    print("\n" + "=" * 72)
    print("  MERCURY IT SUPPLY CHAIN BREACH ANALYSIS")
    print("  25 Employees. 11+ Organisations. One Ransomware Attack.")
    print("=" * 72)
    print(f"\n  BREACH PROFILE")
    print(f"    Target           : {profile['target']} ({profile['employees']} employees)")
    print(f"    Ransomware       : {profile['ransomware_group']}")
    print(f"    Data claimed     : {profile['data_claimed_tb']} TB")
    print(f"    Date             : {profile['breach_date']}")
    print(f"\n  DOWNSTREAM IMPACT")
    for _, org in orgs.iterrows():
        critical = " ◄ CRITICAL" if org["critical"] else ""
        print(f"    • {org['org']:<50s} [{org['type']}]{critical}")
    print(f"\n  THE SUPPLY CHAIN LESSON")
    print(f"    A 25-person MSP in Wellington held:")
    print(f"      - 14,500 coronial files (deceased persons)")
    print(f"      - 4,000 post-mortem examination records")
    print(f"      - 8,500 bereavement care records")
    print(f"      - 5,500 cardiac disease registry records")
    print(f"      - 34,000 health insurance member records")
    print(f"    When LockBit compromised Mercury IT, all of these")
    print(f"    became inaccessible simultaneously.")
    print(f"\n  KEY QUESTION")
    print(f"    Why were NZ government agencies entrusting some of the")
    print(f"    country's most sensitive data to a 25-person company")
    print(f"    with no public evidence of security certification?\n")

# ── MAIN ────────────────────────────────────────────────────

def main():
    set_style()
    print("\nLoading Mercury IT breach data...")
    profile, orgs, timeline, risks, metrics = load_data()
    print_report(profile, orgs, risks)
    print("Generating charts...")
    plot_cascade_diagram(orgs)
    plot_data_impact(metrics)
    plot_org_type_breakdown(orgs)
    plot_supply_chain_risks(risks)
    plot_concentration_risk()
    plot_timeline(timeline)
    plot_iso_controls_failed(risks)
    print(f"  ✓ 7 charts saved to {OUTPUT_DIR}/\n")

if __name__ == "__main__":
    main()
