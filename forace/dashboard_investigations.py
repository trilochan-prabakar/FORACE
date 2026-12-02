"""Streamlit workflow for FORACE V3 evidence-centric investigations."""
from pathlib import Path
import sqlite3

import pandas as pd
import streamlit as st

from forace.investigations import (
    add_finding, add_note, add_scan, create_investigation,
    get_investigation, list_investigations, update_investigation, verify_investigations,
)
from forace.investigation_analysis import build_timeline, compare_case_scans
from forace.investigation_evidence import (
    export_investigation, verify_case_evidence, verify_export,
)
from forace.observations import verify_observation_history
from forace.paths import project_path


def _v3_schema_status(db_path):
    """Inspect schema availability without creating or modifying database state."""
    path = Path(db_path).resolve()
    if not path.is_file():
        return False, "Database does not exist."
    try:
        uri = path.as_uri() + "?mode=ro"
        with sqlite3.connect(uri, uri=True) as connection:
            tables = {
                row[0] for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            version = connection.execute("PRAGMA user_version").fetchone()[0]
        required = {"scan_runs", "file_observations", "observation_errors", "investigations"}
        if version > 5:
            return False, f"Database schema {version} is newer than this FORACE version."
        if version < 5 or not required.issubset(tables):
            return False, (
                "V3 investigation schema is not initialized. Run "
                "`python -m forace case-list --db <database-path>` once, "
                "then reopen the dashboard."
            )
        return True, "ready"
    except sqlite3.Error as error:
        return False, f"Database could not be inspected in read-only mode: {error}"


def render(db_path):
    st.title("Investigations")
    st.caption("Group verified scan evidence, reconstruct observed transitions, record analyst notes and export a portable case package.")
    if not Path(db_path).is_file():
        st.info("Initialize FORACE and record at least one scan before creating an investigation.")
        return
    schema_ready, schema_message = _v3_schema_status(db_path)
    if not schema_ready:
        st.warning(schema_message)
        return

    with st.expander("Create investigation", expanded=False):
        with st.form("forace_create_investigation"):
            title = st.text_input("Case title", max_chars=200)
            description = st.text_area("Description", max_chars=10000)
            submitted = st.form_submit_button("Create case", type="primary")
        if submitted:
            try:
                created = create_investigation(db_path, title, description)
                st.success(f"Created case {created['id']}")
                st.rerun()
            except (OSError, ValueError, RuntimeError) as error:
                st.error(str(error))

    cases = list_investigations(db_path)
    if not cases:
        st.info("No investigation cases exist yet.")
        return

    labels = {case["id"]: f"{case['title']} · {case['status']} · {case['id'][:8]}" for case in cases}
    selected = st.selectbox("Select investigation", options=list(labels), format_func=lambda value: labels[value])
    try:
        case = get_investigation(db_path, selected)
        verification = verify_case_evidence(db_path, selected)
        observation_status = verify_observation_history(db_path)
        case_status = verify_investigations(db_path)
    except (OSError, ValueError, RuntimeError) as error:
        st.error(str(error))
        return

    a, b, c, d = st.columns(4)
    a.metric("Scans", len(case["scans"]))
    b.metric("Findings", len(case["findings"]))
    c.metric("Notes", len(case["notes"]))
    d.metric("Case status", case["status"].upper())
    if verification["valid"]:
        st.success("Case and source evidence verified.")
    else:
        st.error("Evidence verification failed: " + "; ".join(verification["problems"]))
    st.caption(f"Observation ledger: {observation_status['status']} · Case audit: {case_status['status']}")

    with st.expander("Case details and updates"):
        st.write(case["description"] or "No description supplied.")
        with st.form("forace_update_investigation"):
            new_title = st.text_input("Title", value=case["title"], max_chars=200)
            new_description = st.text_area("Description", value=case["description"], max_chars=10000)
            new_status = st.selectbox("Status", ["open", "closed"], index=0 if case["status"] == "open" else 1)
            update = st.form_submit_button("Save case details")
        if update:
            try:
                update_investigation(db_path, selected, title=new_title,
                                     description=new_description, status=new_status)
                st.success("Case updated.")
                st.rerun()
            except (OSError, ValueError, RuntimeError) as error:
                st.error(str(error))

    left, right = st.columns(2)
    with left:
        with st.form("forace_add_scan"):
            st.markdown("**Associate scan**")
            scan_id = st.number_input("Scan ID", min_value=1, step=1, key="forace_scan_id")
            add_scan_submit = st.form_submit_button("Add scan")
        if add_scan_submit:
            try:
                add_scan(db_path, selected, int(scan_id))
                st.success("Scan associated.")
                st.rerun()
            except (OSError, ValueError, RuntimeError) as error:
                st.error(str(error))
    with right:
        with st.form("forace_add_finding"):
            st.markdown("**Associate finding**")
            finding_id = st.number_input("Finding ID", min_value=1, step=1, key="forace_finding_id")
            add_finding_submit = st.form_submit_button("Add finding")
        if add_finding_submit:
            try:
                add_finding(db_path, selected, int(finding_id))
                st.success("Finding associated.")
                st.rerun()
            except (OSError, ValueError, RuntimeError) as error:
                st.error(str(error))

    with st.form("forace_add_note"):
        note = st.text_area("Analyst note", max_chars=10000)
        note_submit = st.form_submit_button("Append note")
    if note_submit:
        try:
            add_note(db_path, selected, note)
            st.success("Note appended to the audit history.")
            st.rerun()
        except (OSError, ValueError, RuntimeError) as error:
            st.error(str(error))

    st.markdown("### Chronological evidence timeline")
    try:
        timeline = build_timeline(db_path, selected)
        if timeline["events"]:
            st.dataframe(pd.DataFrame(timeline["events"]), width="stretch", hide_index=True)
        else:
            st.info("Associate two or more scans to reconstruct transitions. A single scan is shown as a scan event only.")
        st.caption("Transitions are bounded by recorded scan times. FORACE does not claim to reconstruct transient changes between scans.")
        comparisons = compare_case_scans(db_path, selected)
        if comparisons:
            with st.expander("Adjacent scan comparisons"):
                for result in comparisons:
                    st.markdown(f"**Scan {result['before_scan_id']} → {result['after_scan_id']}**")
                    st.write(f"{result['change_count']} observed changes · {result['gap_count']} evidence gaps")
                    if result["changes"]:
                        st.dataframe(pd.DataFrame(result["changes"]), width="stretch", hide_index=True)
                    if result["observation_gaps"]:
                        st.warning("One or more paths could not be conclusively classified.")
                        st.dataframe(pd.DataFrame(result["observation_gaps"]), width="stretch", hide_index=True)
    except (OSError, ValueError, RuntimeError) as error:
        st.error(f"Timeline unavailable: {error}")

    st.markdown("### Export and verification")
    export_name = st.text_input(
        "Export directory",
        value=f"reports/forace-case-{selected[:8]}",
        key="forace_export_directory",
    )
    if st.button("Generate JSON, HTML and CSV evidence package", type="primary"):
        try:
            result = export_investigation(db_path, selected, project_path(export_name))
            st.success(f"Export created at {result['output_dir']}")
            st.code(result["manifest_sha256"], language=None)
            st.caption(result["note"])
        except (OSError, ValueError, RuntimeError) as error:
            st.error(str(error))
    export_path = st.text_input(
        "Existing export directory to verify",
        value=export_name,
        key="forace_verify_export_directory",
    )
    if st.button("Verify exported package"):
        result = verify_export(project_path(export_path))
        if result["valid"]:
            st.success(result["message"])
        else:
            st.error(result["message"])
        st.json(result)
