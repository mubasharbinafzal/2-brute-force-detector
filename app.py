
import streamlit as st
import pandas as pd

from pathlib import Path

from backend.log_parser import parse_auth_log
from backend.detector import detect_brute_force
from backend.evaluator import evaluate_detection
from backend.sample_generator import generate_sample_log


BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR / "data"

DATA_DIR.mkdir(exist_ok=True)

st.set_page_config(
    page_title="Brute Force Detector",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ SOC Brute-Force Detection System")

st.write(
    "Monitor Linux authentication logs and identify "
    "suspicious login activity."
)

# Sidebar configuration

st.sidebar.header("Detection Configuration")

threshold = st.sidebar.number_input(
    "Failed attempts threshold",
    min_value=2,
    max_value=100,
    value=5
)

window_minutes = st.sidebar.number_input(
    "Time window (minutes)",
    min_value=1,
    max_value=1440,
    value=5
)

# Sample log generation

if st.button("Generate Sample Authentication Logs"):
    generate_sample_log(DATA_DIR / "auth.log")
    st.success("Sample logs generated successfully!")

# Upload logs

uploaded_file = st.file_uploader(
    "Upload Linux auth.log",
    type=["log", "txt"]
)

sample_path = DATA_DIR / "auth.log"

if uploaded_file:

    log_text = uploaded_file.getvalue().decode(
        "utf-8", errors="replace"
    )

elif sample_path.exists():

    log_text = sample_path.read_text(
        encoding="utf-8",
        errors="replace"
    )

else:

    log_text = ""

if log_text:

    # Parse authentication logs

    events, summary = parse_auth_log(log_text)

    # Run detection engine

    alerts = detect_brute_force(
        events,
        threshold=int(threshold),
        window_minutes=int(window_minutes)
    )

    # Dashboard metrics

    total_logs = len(log_text.splitlines())
    failed_attempts = len(events)

    unique_ips = len({
        event["ip_address"] for event in events
    })

    suspicious_ips = len({
        alert["ip_address"] for alert in alerts
    })

    st.divider()

    st.subheader("Security Overview")

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Total Log Lines", total_logs)
    col2.metric("Failed Logins", failed_attempts)
    col3.metric("Unique IPs", unique_ips)
    col4.metric("Suspicious IPs", suspicious_ips)

    st.divider()

    # Security alerts

    st.subheader("🚨 Security Alerts")

    if alerts:

        alert_df = pd.DataFrame(alerts)

        st.dataframe(
            alert_df,
            use_container_width=True,
            hide_index=True
        )

        st.download_button(
            "Download Security Alerts CSV",
            alert_df.to_csv(index=False),
            file_name="security_alerts.csv",
            mime="text/csv"
        )

    else:

        st.success(
            "No brute-force patterns detected."
        )

    st.divider()

    # Parsed events

    st.subheader("Authentication Events")

    if events:

        events_df = pd.DataFrame(events)

        st.dataframe(
            events_df,
            use_container_width=True,
            hide_index=True
        )

        st.download_button(
            "Download Failed Login Events",
            events_df.to_csv(index=False),
            file_name="failed_logins.csv",
            mime="text/csv"
        )

        # IP analysis chart

        st.subheader("Failed Login Attempts by IP")

        ip_counts = (
            events_df.groupby("ip_address")
            .size()
            .sort_values(ascending=False)
        )

        st.bar_chart(ip_counts)

    else:

        st.warning(
            "No supported failed login events found."
        )

    # Evaluation

    st.divider()

    st.subheader("📊 Detection Performance")

    if sample_path.exists() and not uploaded_file:

        actual_attack_ips = {"203.0.113.50"}

        predicted_attack_ips = {
            alert["ip_address"] for alert in alerts
        }

        metrics = evaluate_detection(
            actual_attack_ips,
            predicted_attack_ips
        )

        c1, c2, c3 = st.columns(3)

        c1.metric(
            "Precision",
            f'{metrics["precision"]:.2%}'
        )

        c2.metric(
            "Recall",
            f'{metrics["recall"]:.2%}'
        )

        c3.metric(
            "F1 Score",
            f'{metrics["f1_score"]:.2%}'
        )

        st.caption(
            "These metrics use the simulated attack IP "
            "in the included sample dataset."
        )

    # Parsing information

    with st.expander("Log Parsing Information"):

        st.json(summary)

else:

    st.info(
        "Generate sample logs or upload an authentication log "
        "to start monitoring."
    )

st.divider()

st.caption(
    "Educational defensive security monitoring project. "
    "Alerts require investigation and do not prove compromise."
)
