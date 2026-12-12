"""
Scam Classifier - Excel knowledge base version

This version replaces the old triggers.txt approach with the new Excel keyword database.
It loads indicators, scam types, psychological triggers, risk levels and combination rules
from Keyword Database.xlsx.
"""

import re
from collections import Counter

import pandas as pd
import streamlit as st


# -----------------------------------------------------------------------------
# 1. Basic text cleaning helpers
# -----------------------------------------------------------------------------

def clean_text(value):
    """Convert any value to clean lower-case text for matching."""
    if pd.isna(value):
        return ""
    return str(value).strip()


def normalise(value):
    """Lower-case version used for comparisons."""
    return clean_text(value).lower()


def split_list(value):
    """
    Split comma-separated values into a clean list.
    Example: 'Fear, Urgency' becomes ['Fear', 'Urgency'].
    """
    text = clean_text(value)
    if not text:
        return []
    return [item.strip() for item in text.split(",") if item.strip()]


def phrase_found(message, phrase):
    """
    Check whether a keyword or phrase appears in the message.

    This uses a simple case-insensitive search. It is intentionally simple because
    the project is based on an explainable rule-based approach.
    """
    phrase = normalise(phrase)
    if not phrase:
        return False
    return phrase in message


# -----------------------------------------------------------------------------
# 2. Load the Excel knowledge base
# -----------------------------------------------------------------------------

@st.cache_data
def load_knowledge_base(excel_file):
    """
    Load all required sheets from the Excel database.

    cache_data means Streamlit does not reload the spreadsheet every time the
    user interacts with the page. It only reloads if the file changes.
    """
    keywords = pd.read_excel(excel_file, sheet_name="Keywords")
    scam_types = pd.read_excel(excel_file, sheet_name="Scam Types")
    psychological_triggers = pd.read_excel(excel_file, sheet_name="Psychological Triggers")
    risk_levels = pd.read_excel(excel_file, sheet_name="Risk Levels")
    confidence_scores = pd.read_excel(excel_file, sheet_name="Confidence Score")
    combination_rules = pd.read_excel(excel_file, sheet_name="Combination Rules")
    legitimate_indicators = pd.read_excel(excel_file, sheet_name="Legitimate Indicators")

    # Remove completely blank rows and any accidental unnamed columns.
    sheets = [
        keywords,
        scam_types,
        psychological_triggers,
        risk_levels,
        confidence_scores,
        combination_rules,
        legitimate_indicators,
    ]

    cleaned_sheets = []
    for df in sheets:
        df = df.dropna(how="all")
        df = df.loc[:, ~df.columns.astype(str).str.startswith("Unnamed")]
        cleaned_sheets.append(df)

    return tuple(cleaned_sheets)


# -----------------------------------------------------------------------------
# 3. Match keywords and legitimate indicators
# -----------------------------------------------------------------------------

def find_keyword_matches(message, keywords):
    """Find all keyword database rows that match the submitted message."""
    cleaned_message = normalise(message)
    matches = []

    for _, row in keywords.iterrows():
        phrase = clean_text(row.get("Keyword/Phrase", ""))
        if phrase_found(cleaned_message, phrase):
            matches.append(row.to_dict())

    return matches


def find_legitimate_matches(message, legitimate_indicators):
    """Find legitimate indicators, which usually reduce the risk score."""
    cleaned_message = normalise(message)
    matches = []

    for _, row in legitimate_indicators.iterrows():
        phrase = clean_text(row.get("Phrase", ""))
        if phrase_found(cleaned_message, phrase):
            matches.append(row.to_dict())

    return matches


# -----------------------------------------------------------------------------
# 4. Resolve risk level and confidence from lookup tables
# -----------------------------------------------------------------------------

def score_in_range(score, range_text):
    """
    Check whether a score fits a range from Excel.
    Supports formats such as '0-10', '11-20' and '61+'.
    """
    text = clean_text(range_text)

    if text.endswith("+"):
        lower = int(text.replace("+", ""))
        return score >= lower

    if "-" in text:
        lower, upper = text.split("-", 1)
        return int(lower) <= score <= int(upper)

    return False


def lookup_score_label(score, lookup_df, label_column, default_label):
    """Return the label that matches a score range."""
    for _, row in lookup_df.iterrows():
        if score_in_range(score, row.get("Score", "")):
            return row.to_dict()

    return {label_column: default_label, "Advice": "Use caution and verify the message."}


# -----------------------------------------------------------------------------
# 5. Scam type and trigger lookups
# -----------------------------------------------------------------------------

def build_scam_type_lookup(scam_types):
    """Create dictionaries so scam IDs and scam names can both be looked up."""
    by_id = {}
    by_name = {}

    for _, row in scam_types.iterrows():
        scam_id = clean_text(row.get("ID", ""))
        scam_name = clean_text(row.get("Scam Type", ""))

        if scam_id:
            by_id[scam_id.upper()] = row.to_dict()
        if scam_name:
            by_name[scam_name.lower()] = row.to_dict()

    return by_id, by_name

def safe_text(value, fallback="Not available"):
    if pd.isna(value) or str(value).strip().lower() == "nan":
        return fallback
    return str(value)

def resolve_scam_types(matches, scam_types):
    """
    Count the associated scam types found in matched keyword rows.

    This supports either IDs such as SC001 or names such as Banking Scam.
    """
    by_id, by_name = build_scam_type_lookup(scam_types)
    scam_counter = Counter()
    scam_details = {}

    for match in matches:
        values = split_list(match.get("Associated Scam Type", ""))

        for value in values:
            value_clean = clean_text(value)
            value_upper = value_clean.upper()
            value_lower = value_clean.lower()

            if not value_clean or value_lower == "general":
                continue

            if value_upper in by_id:
                scam_id = value_upper
                detail = by_id[scam_id]
            elif value_lower in by_name:
                detail = by_name[value_lower]
                scam_id = clean_text(detail.get("ID", value_clean))
            else:
                scam_id = value_clean
                detail = {"ID": scam_id, "Scam Type": value_clean, "Description": "", "User Advice": ""}

            scam_counter[scam_id] += int(match.get("Weight", 0) or 0)
            scam_details[scam_id] = detail

    return scam_counter, scam_details


def resolve_psychological_triggers(matches, psychological_triggers):
    """Count and describe psychological triggers detected in the message."""
    trigger_counter = Counter()
    trigger_lookup = {
        normalise(row.get("Trigger", "")): row.to_dict()
        for _, row in psychological_triggers.iterrows()
    }

    for match in matches:
        for trigger in split_list(match.get("Psychological Trigger", "")):
            if trigger.lower() == "none":
                continue
            trigger_counter[trigger] += int(match.get("Weight", 0) or 0)

    details = {}
    for trigger in trigger_counter:
        details[trigger] = trigger_lookup.get(normalise(trigger), {})

    return trigger_counter, details


# -----------------------------------------------------------------------------
# 6. Combination rules
# -----------------------------------------------------------------------------

def build_evidence_terms(matches):
    """
    Build a set of terms detected in the message.

    Combination rules can then match against category names, indicator names,
    keyword phrases and psychological trigger names.
    """
    terms = set()

    for match in matches:
        fields = [
            match.get("Category", ""),
            match.get("Indicator", ""),
            match.get("Keyword/Phrase", ""),
        ]

        for field in fields:
            if clean_text(field):
                terms.add(normalise(field))

        for trigger in split_list(match.get("Psychological Trigger", "")):
            terms.add(normalise(trigger))

    # Add a few aliases to cope with small wording differences in the database.
    if "credential theft" in terms:
        terms.add("credentials")
    if "links" in terms:
        terms.add("link")
    if "link" in terms:
        terms.add("links")
    if "bank account" in terms:
        terms.add("bank")
    if "security warning" in terms:
        terms.add("security warning")
    if "deadline" in terms:
        terms.add("time pressure")

    return terms


def apply_combination_rules(matches, combination_rules):
    """Apply bonus scores when two related indicators are both present."""
    evidence_terms = build_evidence_terms(matches)
    triggered_rules = []
    bonus_score = 0

    for _, row in combination_rules.iterrows():
        trigger_1 = normalise(row.get("Trigger 1", ""))
        trigger_2 = normalise(row.get("Trigger 2", ""))

        if trigger_1 in evidence_terms and trigger_2 in evidence_terms:
            rule = row.to_dict()
            triggered_rules.append(rule)
            bonus_score += int(rule.get("Bonus Score", 0) or 0)

    return triggered_rules, bonus_score


# -----------------------------------------------------------------------------
# 7. Overall analysis function
# -----------------------------------------------------------------------------

def analyse_message(message, data):
    """Run the full scam analysis process."""
    (
        keywords,
        scam_types,
        psychological_triggers,
        risk_levels,
        confidence_scores,
        combination_rules,
        legitimate_indicators,
    ) = data

    keyword_matches = find_keyword_matches(message, keywords)
    legitimate_matches = find_legitimate_matches(message, legitimate_indicators)
    triggered_rules, bonus_score = apply_combination_rules(keyword_matches, combination_rules)

    keyword_score = sum(int(match.get("Weight", 0) or 0) for match in keyword_matches)
    legitimate_score = sum(int(match.get("Weight", 0) or 0) for match in legitimate_matches)

    total_score = max(0, keyword_score + bonus_score + legitimate_score)

    risk = lookup_score_label(total_score, risk_levels, "Classification", "Unknown")
    confidence = lookup_score_label(total_score, confidence_scores, "Confidence", "Unknown")
    scam_counter, scam_details = resolve_scam_types(keyword_matches, scam_types)
    trigger_counter, trigger_details = resolve_psychological_triggers(keyword_matches, psychological_triggers)

    return {
        "keyword_matches": keyword_matches,
        "legitimate_matches": legitimate_matches,
        "triggered_rules": triggered_rules,
        "keyword_score": keyword_score,
        "bonus_score": bonus_score,
        "legitimate_score": legitimate_score,
        "total_score": total_score,
        "risk": risk,
        "confidence": confidence,
        "scam_counter": scam_counter,
        "scam_details": scam_details,
        "trigger_counter": trigger_counter,
        "trigger_details": trigger_details,
    }


# -----------------------------------------------------------------------------
# 8. Streamlit user interface
# -----------------------------------------------------------------------------

def reset_form():
    st.session_state.user_message = ""
    st.session_state.message_type = "Email"
    st.session_state.other_details = ""


st.set_page_config(page_title="Explainable Scam Triage Tool", page_icon="🛡️")

st.title("Explainable Scam Triage Tool")
st.write(
    "Paste an email, text message or other message below. The tool will compare it "
    "against the Excel knowledge base and explain which scam indicators were detected."
)

# Keep the database path simple. Put this file in the same folder as the Python app.
DATABASE_FILE = "Keyword Database.xlsx"

try:
    data = load_knowledge_base(DATABASE_FILE)
except FileNotFoundError:
    st.error(
        "The keyword database could not be found. Make sure 'Keyword Database.xlsx' "
        "is in the same folder as this Python file."
    )
    st.stop()
except Exception as error:
    st.error(f"There was a problem loading the keyword database: {error}")
    st.stop()

user_message = st.text_area("Paste in the message text", height=220, key="user_message")

message_type = st.selectbox("Select the message type:", ["Email", "SMS", "Other"], key="message_type")

if message_type == "Other":
    st.text_input("Please provide details", key="other_details")

col1, col2 = st.columns(2)

with col1:
    submit_clicked = st.button("Analyse message")

with col2:
    st.button("Reset", on_click=reset_form)

if submit_clicked:
    if not user_message.strip():
        st.warning("Please paste a message before submitting.")
        st.stop()

    result = analyse_message(user_message, data)

    st.subheader("Scam Check Results")

    risk_level = result["risk"].get("Classification", "Unknown")

    if risk_level == "Low":
        st.success("🟢 Low Risk")
    elif risk_level == "Moderate":
        st.warning("🟠 Moderate Risk")
    elif risk_level == "High":
        st.error("🔴 High Risk")
    elif risk_level == "Critical":
        st.error("⚫ Critical Risk")
    else:
        st.info(f"Risk level: {risk_level}")

    confidence = result["confidence"].get("Confidence", "Unknown")

    if confidence == "Low Confidence":
        st.success("🟢 Low Confidence")
    elif confidence == "Moderate Confidence":
        st.warning("🟠 Moderate Confidence")
    elif confidence == "High Confidence":
        st.error("🔴 High Confidence")
    elif confidence == "Very High Confidence":
        st.error("⚫ Very High Confidence")
    else:
        st.info(f"Confidence: {confidence}")

    st.subheader("Overview")

    top_scam = None
    if result["scam_counter"]:
        top_scam_id, top_scam_score = result["scam_counter"].most_common(1)[0]
        top_scam_details = result["scam_details"].get(top_scam_id, {})
        top_scam = top_scam_details.get("Scam Type", top_scam_id)

    if top_scam:
        st.write(
            f"This message has been classified as **{risk_level} Risk** and most closely resembles a **{top_scam}**. "
        )
    else:
        st.write(
            f"This message contains some suspicious indicators. "
            f"The final risk score is **{result['total_score']}**, which has been classified as **{risk_level} risk**."
        )

    if result["keyword_matches"]:
        matched_words = [match.get("Keyword/Phrase", "") for match in result["keyword_matches"][:5]]
        st.write("The strongest warning signs detected were:")
        for word in matched_words:
            st.write(f"- {word}")

    st.write(f"**Message type:** {message_type}")
    st.write(f"**Keyword score:** {result['keyword_score']}")
    st.write(f"**Combination rule bonus:** {result['bonus_score']}")
    st.write(f"**Legitimate indicator adjustment:** {result['legitimate_score']}")
    st.write(f"**Final risk score:** {result['total_score']}")

    st.subheader("Matched Scam Indicators")
    if result["keyword_matches"]:
        display_columns = [
            "ID",
            "Category",
            "Indicator",
            "Keyword/Phrase",
            "Weight",
            "Severity",
            "Explanation",
        ]
        matches_df = pd.DataFrame(result["keyword_matches"])
        available_columns = [col for col in display_columns if col in matches_df.columns]
        st.dataframe(matches_df[available_columns], use_container_width=True)
    else:
        st.info("No scam indicators were found in the keyword database.")

    st.subheader("Psychological Techniques Detected")
    if result["trigger_counter"]:
        for trigger, score in result["trigger_counter"].most_common():
            details = result["trigger_details"].get(trigger, {})
            explanation = details.get("Explanation") or details.get("Description") or ""
            st.write(f"**{trigger}** ({score})")
            if explanation:
                st.caption(explanation)
    else:
        st.info("No psychological triggers were detected.")

    st.subheader("Likely Scam Types")

    if result["scam_counter"]:

        # Remove the General scam type if other scam types exist
        scam_items = [
            item for item in result["scam_counter"].most_common()
            if item[0] != "SC000"
        ]

        # If only SC000 exists, show it instead
        if not scam_items:
            scam_items = result["scam_counter"].most_common()

        for scam_id, score in scam_items[:3]:
            details = result["scam_details"].get(scam_id, {})
            scam_name = details.get("Scam Type", scam_id)
            description = details.get("Description", "")
            advice = details.get("User Advice", "")

            st.write(f"**{scam_name}** ({scam_id}) - score {score}")

            if description:
                st.caption(description)

            if advice:
                st.write(f"Advice: {advice}")

    else:
        st.info("No specific scam type could be identified.")

    st.subheader("Combination Rules Triggered")
    if result["triggered_rules"]:
        for rule in result["triggered_rules"]:
            st.write(
                f"**{rule.get('Rule ID', '')}: {rule.get('Trigger 1', '')} + "
                f"{rule.get('Trigger 2', '')}** (+{rule.get('Bonus Score', 0)})"
            )
            st.caption(rule.get("Explanation", ""))
            if clean_text(rule.get("User Advice", "")):
                st.write(f"Advice: {rule.get('User Advice')}")
    else:
        st.info("No combination rules were triggered.")

    st.subheader("Legitimate Indicators Found")
    if result["legitimate_matches"]:
        legit_df = pd.DataFrame(result["legitimate_matches"])
        st.dataframe(legit_df, use_container_width=True)
    else:
        st.write("No legitimate indicators were found.")

    st.subheader("Recommended Action")
    st.write(result["risk"].get("Advice", "Use caution and verify the message."))

    if message_type == "Email":
        st.write("If you believe the email is suspicious, do not reply or click links. You can forward suspicious emails to report@phishing.gov.uk.")
    elif message_type == "SMS":
        st.write("If you believe the text is suspicious, do not reply or click links. You can forward suspicious texts to 7726.")
    else:
        st.write("If you are unsure, verify the message through official contact details before taking action.")
