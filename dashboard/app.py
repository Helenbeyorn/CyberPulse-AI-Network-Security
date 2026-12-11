import streamlit as st
import pandas as pd
import sys
import os
import shap
import plotly.graph_objects as go

# Page configuration MUST come before Streamlit UI commands
st.set_page_config(
    page_title="AI Network Security Intelligence",
    page_icon="🛡️",
    layout="wide"
)


def load_css():
    css_path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "style.css"
    )

    with open(css_path, "r") as file:
        st.markdown(
            f"<style>{file.read()}</style>",
            unsafe_allow_html=True
        )


load_css()


# Add project root to Python path FIRST
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)


# Import project modules AFTER setting the path
from genai.llm_explainer import (
    generate_llm_explanation,
    generate_shap_summary
)

import ml_engine.pipeline as pipeline
from ml_engine.pipeline import analyze_network_data
from database.alert_database import save_alert, get_alerts


# SIDEBAR BRANDING
st.sidebar.markdown("""
<div class="sidebar-brand">
    <div class="sidebar-logo">CYBERPULSE</div>
    <div class="sidebar-tagline">AI NETWORK INTELLIGENCE</div>
</div>
""", unsafe_allow_html=True)


# METRIC CARD FUNCTION
def display_metric(label, value, description, card_class=""):
    st.markdown(f"""
        <div class="metric-card {card_class}">
            <div class="metric-label">{label}</div>
            <div class="metric-value">{value:,}</div>
            <div class="metric-description">{description}</div>
        </div>
    """, unsafe_allow_html=True)


# DASHBOARD HEADER
st.markdown("""
<div class="header-container">
<div>
<div class="header-title">Threat Monitoring Dashboard</div>
<div class="header-subtitle">AI-powered network traffic analysis and threat intelligence</div>
</div>
<div class="header-status">
<span class="status-dot"></span>
CSV ANALYSIS READY
</div>
</div>
""", unsafe_allow_html=True)

# SESSION STATE
if "investigation_data" not in st.session_state:
    st.session_state.investigation_data = None


# DASHBOARD INTRODUCTION
st.title("🛡️ AI-Powered Network Security Intelligence")

st.markdown(
    "Analyze network traffic using Machine Learning and AI."
)

st.divider()


# --------------------------------
# NETWORK DATA INGESTION
# --------------------------------

st.markdown("""
<div class="upload-heading">
    ◈ Network Data Ingestion
</div>

<div class="upload-description">
    Upload CIC-IDS2017-compatible network flow CSV files
    for AI-powered threat analysis.
</div>
""", unsafe_allow_html=True)

with st.container(border=True):

    uploaded_files = st.file_uploader(
        "Select network traffic CSV files",
        type=["csv"],
        accept_multiple_files=True,
        help="Upload one or more compatible CIC-IDS2017 flow CSV files."
    )

    st.caption(
        "Supported format: CIC-IDS2017-compatible CSV | "
        "Multiple files supported"
    )

if uploaded_files:

    for file_number, uploaded_file in enumerate(uploaded_files):
        file_key = f"{file_number}_{uploaded_file.name}"

        st.subheader(f"File: {uploaded_file.name}")

        try:
            # Read uploaded CSV
            raw_data = pd.read_csv(
                uploaded_file,
                low_memory=False
            )

            if raw_data.empty:
                st.warning(f"{uploaded_file.name} is empty.")
                continue
            st.write("Uploaded data shape:", raw_data.shape)

            # Run ML pipeline
            results, summary = analyze_network_data(raw_data)

            # DASHBOARD METRICS

            st.markdown("### Security Overview")

            col1, col2, col3, col4 = st.columns(4)

            with col1:
                display_metric(
                    "TOTAL TRAFFIC",
                    summary["total_records"],
                    "Records analyzed"
                )

            with col2:
                display_metric(
                    "DETECTED ATTACKS",
                    summary["attacks_detected"],
                    "Random Forest",
                    "metric-attack"
                )

            with col3:
                display_metric(
                    "ANOMALIES",
                    summary["anomalies_detected"],
                    "Isolation Forest",
                    "metric-anomaly"
                )

            with col4:
                display_metric(
                    "HIGH-RISK RECORDS",
                    summary["both_flagged"],
                    "Flagged by both models",
                    "metric-highrisk"
                )

            st.markdown("""
                <div style="
                    background: rgba(0, 229, 255, 0.10);
                    border: 1px solid rgba(0, 229, 255, 0.35);
                    border-left: 4px solid #00e5ff;
                    border-radius: 10px;
                    padding: 14px 18px;
                    color: #00e5ff;
                    font-weight: 600;
                    margin: 10px 0;
                ">
                    ✓ Analysis completed successfully!
                </div>
                """, unsafe_allow_html=True)

          

            st.divider()

            

            # Display detailed predictions
            st.subheader("Traffic Analysis Results")

            st.dataframe(
                results,
                use_container_width=True,
                height=350,
                
            )
                        # --------------------------------
            # SECURITY ASSESSMENT REPORT
            # --------------------------------

            st.markdown("""
            <div class="report-panel">
                <div class="report-heading">
                    ◈ Security Assessment Report
                </div>
                <div class="report-caption">
                    Summary of network traffic analysis, model detections
                    and recommended investigation actions.
                </div>
            </div>
            """, unsafe_allow_html=True)

            total = summary["total_records"]
            attacks = summary["attacks_detected"]
            anomalies = summary["anomalies_detected"]
            both = summary["both_flagged"]
            disagreements = summary["model_disagreements"]

            report = f"""
            NETWORK SECURITY ASSESSMENT REPORT
            ===================================

            1. TRAFFIC OVERVIEW

            Total Records Analysed: {total}

            2. MODEL DETECTION RESULTS

            Random Forest Attack Detections: {attacks}

            Isolation Forest Anomalies: {anomalies}

            Records Flagged by Both Models: {both}

            Model Disagreements: {disagreements}

            3. SECURITY RECOMMENDATIONS

            """

            if attacks > 0:
                report += "- Investigate traffic classified as ATTACK by Random Forest.\n"

            if anomalies > 0:
                report += "- Examine anomalous traffic for unusual network behaviour.\n"

            if disagreements > 0:
                report += "- Review records where the two models disagree.\n"

            if attacks == 0 and anomalies == 0:
                report += "- No suspicious records were flagged. Continue routine monitoring.\n"

            report += """
            NOTE:
            These results are model predictions, not confirmation of actual attacks.
            Further investigation is required before taking security action.
            """

            st.text_area(
                "Generated Security Report",
                report,
                height=300,
                key=f"report_{file_key}"
            )

            st.download_button(
                label="📥 Download Security Report",
                data=report,
                file_name=f"security_report_{uploaded_file.name.rsplit('.', 1)[0]}.txt",
                mime="text/plain",
                key=f"report_download_{file_key}"
            )

             # THREAT DISTRIBUTION DONUT CHART

            st.subheader("Threat Distribution")

            threat_counts = results["Threat_Status"].value_counts()

            threat_colors = {
                "NORMAL": "#00e5ff",
                "ML_ATTACK": "#fb7185",
                "POTENTIAL_UNKNOWN_THREAT": "#facc15",
                "BOTH_MODELS_FLAGGED": "#a855f7"
            }

            chart_col, info_col = st.columns([1.2, 1])

            with chart_col:

                fig = go.Figure(data=[go.Pie(
                    labels=threat_counts.index,
                    values=threat_counts.values,
                    hole=0.68,
                    marker=dict(
                        colors=[
                            threat_colors.get(label, "#8995ad")
                            for label in threat_counts.index
                        ]
                    ),
                    textinfo="percent"
                )])

                fig.update_layout(
                    height=400,
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                    font=dict(color="#ffffff", size=13),
                    legend=dict(
                        font=dict(color="#ffffff", size=12),
                        title=dict(font=dict(color="#ffffff"))
                    )
                )

                fig.update_traces(
                    textfont=dict(color="#ffffff", size=13),
                    outsidetextfont=dict(color="#ffffff", size=12),
                    marker=dict(
                        line=dict(color="#080b16", width=2)
                    )
                )

                st.plotly_chart(
                    fig,
                    use_container_width=True,
                    key=f"threat_chart_{file_key}"
                )

            with info_col:

                for status, count in threat_counts.items():
                    st.markdown(f"""
                    <div class="chart-panel" style="margin-bottom:12px;">
                        <b>{status.replace("_", " ")}</b>
                        <h2>{count:,}</h2>
                    </div>
                    """, unsafe_allow_html=True)


            # --------------------------------
            # RECENT SECURITY ALERTS
            # --------------------------------

            st.markdown("<br>", unsafe_allow_html=True)

            recent_alerts = get_alerts()

            st.markdown("""
            <div class="alert-panel">
                <div class="alert-title">
                    🚨 Recent Security Alerts
                </div>
            </div>
            """, unsafe_allow_html=True)

            if not recent_alerts.empty:

                for _, alert in recent_alerts.head(5).iterrows():

                    st.markdown(f"""
                    <div class="alert-item">
                        <div class="alert-status">
                            {alert['threat_status'].replace('_', ' ')}
                        </div>
                        <div class="alert-time">
                            {alert['timestamp']}
                        </div>
                    </div>
                    """, unsafe_allow_html=True)

            else:
                st.info("No saved security alerts yet.")

            st.divider()

           

            # --------------------------------
            # SUSPICIOUS TRAFFIC INVESTIGATION
            # --------------------------------

            st.markdown("<br>", unsafe_allow_html=True)

            st.markdown("""
            <div class="investigation-heading">
                🚨 Suspicious Traffic Investigation
            </div>
            <div class="investigation-caption">
                Review, filter and export traffic flagged by the detection models.
            </div>
            """, unsafe_allow_html=True)


            # Select records flagged by at least one model
            suspicious_mask = results["Threat_Status"] != "NORMAL"
            suspicious_results = results.loc[suspicious_mask].copy()


            # Investigation summary
            total_suspicious = len(suspicious_results)

            st.markdown(f"""
            <div class="investigation-card">
                <div class="investigation-label">
                    SUSPICIOUS RECORDS IDENTIFIED
                </div>
                <div class="investigation-count">
                    {total_suspicious:,}
                </div>
            </div>
            """, unsafe_allow_html=True)


            # Threat status filter
            filter_col, download_col = st.columns([2, 1])

            with filter_col:

                threat_options = [
                    "ALL",
                    "ML_ATTACK",
                    "POTENTIAL_UNKNOWN_THREAT",
                    "BOTH_MODELS_FLAGGED"
                ]

                selected_threat = st.selectbox(
                    "Filter by Threat Status",
                    threat_options,
                    key=f"threat_filter_{file_key}"
                )

            # Apply filter
            if selected_threat == "ALL":

                filtered_results = suspicious_results

            else:

                filtered_results = suspicious_results[
                    suspicious_results["Threat_Status"] == selected_threat
                ]


            with download_col:

                st.markdown("<br>", unsafe_allow_html=True)

                csv_data = filtered_results.to_csv(index=True).encode("utf-8")

                st.download_button(
                    label="📥 Export CSV",
                    data=csv_data,
                    file_name=f"suspicious_traffic_{uploaded_file.name.rsplit('.', 1)[0]}.csv",
                    mime="text/csv",
                    use_container_width=True,
                    key=f"export_csv_{file_key}"
                )


            st.caption(f"Displaying {len(filtered_results):,} of {total_suspicious:,} suspicious records.")


            # Display filtered results
            st.dataframe(
                filtered_results,
                use_container_width=True,
                height=350,
                
            )

                # --------------------------------
            # INDIVIDUAL RECORD INVESTIGATION
            # --------------------------------

            st.markdown("<br>", unsafe_allow_html=True)


            st.markdown("""
                <div class="record-panel">
                <div class="record-heading">
                🔍 Individual Record Investigation
                </div>
                <div class="record-caption">
                Select a suspicious network record to inspect its model predictions
                and generate an explainable AI security assessment.
                </div>
                <div class="record-badge">
                RANDOM FOREST + ISOLATION FOREST + SHAP + LLAMA 3.2
                </div>
                </div>
                """, unsafe_allow_html=True
            )

            if not filtered_results.empty:

                # Select a suspicious record
                selected_index = st.selectbox(
                    "Select a record to investigate",
                    filtered_results.index.tolist(),
                    key=f"record_select_{file_key}"
                )

                if st.button(
                    "Investigate Record & Generate AI Explanation",
                    key=f"investigate_{file_key}"
                ):

                    try:
                        # Get original network record
                        selected_raw = raw_data.iloc[[selected_index]]

                        # Preprocess record
                        processed_record = pipeline.preprocess_data(selected_raw)

                        # Generate SHAP explanation
                        explainer = shap.TreeExplainer(pipeline.rf_model)
                        shap_values = explainer.shap_values(processed_record)

                        # Extract SHAP values for ATTACK class
                        if isinstance(shap_values, list):
                            attack_shap = shap_values[1][0]

                        elif len(shap_values.shape) == 3:
                            attack_shap = shap_values[0, :, 1]

                        else:
                            attack_shap = shap_values[0]

                        # Create explanation table
                        explanation = pd.DataFrame({
                            "Feature": processed_record.columns,
                            "Feature Value": processed_record.iloc[0].values,
                            "SHAP Contribution": attack_shap
                        })

                        explanation["Influence"] = explanation[
                            "SHAP Contribution"
                        ].apply(
                            lambda value: (
                                "Supports ATTACK prediction"
                                if value > 0
                                else "Supports BENIGN prediction"
                            )
                        )

                        explanation["Absolute Contribution"] = (
                            explanation["SHAP Contribution"].abs()
                        )

                        explanation = explanation.sort_values(
                            "Absolute Contribution",
                            ascending=False
                        )

                        st.markdown("""
                        <div class="explanation-heading">
                            ◈ SHAP Feature Contribution
                        </div>

                        <div class="explanation-caption">
                            Identify the network-flow features that influenced the
                            Random Forest attack prediction.
                        </div>
                        """, unsafe_allow_html=True)

                        chart_data = explanation.head(10).sort_values(
                            "SHAP Contribution"
                        )

                        st.bar_chart(
                            chart_data.set_index("Feature")["SHAP Contribution"],
                            horizontal=True
                        )

                        # Verified SHAP contributions
                        st.subheader("SHAP Contribution Summary")

                        shap_summary = generate_shap_summary({
                            "shap_explanations": [
                                {
                                    "feature": row["Feature"],
                                    "actual_value": row["Feature Value"],
                                    "shap_value": float(row["SHAP Contribution"])
                                }
                                for _, row in explanation.head(3).iterrows()
                            ]
                        })

                        for item in shap_summary:
                            st.write(
                                f"**{item['feature']}** | "
                                f"Value: {item['actual_value']} | "
                                f"SHAP: {item['shap_value']:.5f} | "
                                f"{item['contribution']}"
                            )

                        st.divider()

                        st.markdown("""
                            <div class="ai-report-panel">
                            <div class="ai-report-heading">
                            ◈ AI Security Intelligence Report
                            </div>
                            <div class="ai-report-caption">
                            Natural-language interpretation generated using Llama 3.2
                            from model predictions and SHAP evidence.
                            </div>
                            </div>
                            """, unsafe_allow_html=True)
                        
                        evidence = {
                            "random_forest_prediction": results.loc[
                                selected_index, "Random_Forest"
                            ],
                            "attack_probability": float(
                                results.loc[selected_index, "Attack_Probability"]
                            ),
                            "isolation_forest_prediction": results.loc[
                                selected_index, "Isolation_Forest"
                            ],
                            "shap_explanations": [
                                {
                                    "feature": row["Feature"],
                                    "actual_value": row["Feature Value"],
                                    "shap_value": float(row["SHAP Contribution"])
                                }
                                for _, row in explanation.head(3).iterrows()
                            ]
                        }

                        with st.spinner("Generating security explanation..."):
                            ai_report = generate_llm_explanation(evidence)

                        st.markdown(ai_report)

                        # Store investigation in session state
                        st.session_state.investigation_data = {
                            "file_key": file_key,
                            "selected_index": selected_index,
                            "evidence": evidence,
                            "threat_status": results.loc[
                                selected_index, "Threat_Status"
                            ],
                            "ai_report": ai_report
                        }

                        st.markdown("""
                        <div class="explanation-heading">
                            Top 10 Influential Features
                        </div>

                        <div class="explanation-caption">
                            Features ranked by absolute SHAP contribution.
                        </div>
                        """, unsafe_allow_html=True)
                        st.dataframe(
                            explanation.head(10).drop(
                                columns=["Absolute Contribution"]
                            ),
                            use_container_width=True
                        )

                    except Exception as e:
                        st.error(f"Error investigating record: {e}")

                # SAVE ALERT BUTTON - OUTSIDE INVESTIGATE BUTTON
                if (
                    st.session_state.investigation_data is not None
                    and st.session_state.investigation_data.get("file_key") == file_key
                    and st.session_state.investigation_data.get("selected_index") == selected_index
                ):

                    if st.button(
                        "💾 Save Alert to Database",
                        key=f"save_alert_{file_key}"
                    ):

                        investigation = st.session_state.investigation_data
                        evidence = investigation["evidence"]

                        try:
                            save_alert(
                                random_forest=evidence["random_forest_prediction"],
                                attack_probability=evidence["attack_probability"],
                                isolation_forest=evidence["isolation_forest_prediction"],
                                threat_status=investigation["threat_status"],
                                ai_explanation=investigation["ai_report"]
                            )

                            st.success("Alert saved successfully!")
                            st.session_state.investigation_data = None

                        except Exception as e:
                            st.error(f"Error saving alert: {e}")

            else:
                st.info("No suspicious records available for investigation.")
        except Exception as e:
            st.error(
                f"Error processing {uploaded_file.name}: {e}"
            )

st.divider()

st.markdown("""
<div class="history-panel">
    <div class="history-heading">
        ◈ Security Alert History
    </div>
    <div class="history-caption">
        Previously investigated and saved security alerts.
    </div>
</div>
""", unsafe_allow_html=True)

if st.button("View Saved Alerts"):

    alert_history = get_alerts()

    if alert_history.empty:
        st.info("No saved alerts found.")

    else:
        st.success(
            f"Total saved alerts: {len(alert_history)}"
        )

        st.dataframe(
            alert_history,
            use_container_width=True,
            
        )

        # Download alert history
        history_csv = alert_history.to_csv(
            index=False
        ).encode("utf-8")

        st.download_button(
            label="📥 Download Alert History",
            data=history_csv,
            file_name="alert_history.csv",
            mime="text/csv"
        ) 