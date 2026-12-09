import xml.etree.ElementTree as ET
from io import BytesIO

try:
    import yaml
except ImportError:
    yaml = None

try:
    from ansible.errors import AnsibleFilterError
except ImportError:
    class AnsibleFilterError(Exception):
        pass


XCCDF_NAMESPACE = "http://checklists.nist.gov/xccdf/1.2"
OVAL_RESULTS_NAMESPACE = "http://oval.mitre.org/XMLSchema/oval-results-5"


def _local_name(tag):
    return tag.rsplit("}", 1)[-1]


def openscap_test_result(arf_xml, profile_id, inventory_hostname, target_aliases=None):
    try:
        root = ET.fromstring(arf_xml)
    except ET.ParseError as exc:
        raise AnsibleFilterError("ARF XML is malformed: {}".format(exc))

    namespace = "{{{}}}".format(XCCDF_NAMESPACE)
    matches = []
    for test_result in root.iter(namespace + "TestResult"):
        profile = test_result.find(namespace + "profile")
        profile_idref = profile.attrib.get("idref", "") if profile is not None else ""
        profile_match = (
            profile_idref == profile_id
            or profile_idref.endswith("_profile_" + profile_id)
        )
        if not profile_match:
            continue

        target_elements = test_result.findall(namespace + "target")
        targets = [(item.text or "").strip() for item in target_elements]
        target_aliases = target_aliases or []
        accepted_targets = {
            str(item).strip().lower()
            for item in target_aliases
            if str(item).strip()
        }
        accepted_targets.add(str(inventory_hostname).strip().lower())

        for fact in test_result.findall(".//" + namespace + "fact"):
            fact_name = fact.attrib.get("name", "").lower()
            if fact_name.endswith(":host_name") or fact_name.endswith(":fqdn"):
                value = (fact.text or "").strip()
                if value:
                    accepted_targets.add(value.lower())

        target_match = any(
            target.lower() in accepted_targets
            for target in targets
            if target
        )
        if not target_match:
            continue

        fail_ids = []
        rule_counts = {}
        for rule_result in test_result.findall(namespace + "rule-result"):
            result_element = rule_result.find(namespace + "result")
            result = (result_element.text or "").strip() if result_element is not None else ""
            if result:
                rule_counts[result] = rule_counts.get(result, 0) + 1
            if result == "fail":
                fail_ids.append(rule_result.attrib.get("idref", ""))

        matches.append({
            "id": test_result.attrib.get("id", ""),
            "end_time": test_result.attrib.get("end-time", ""),
            "profile_idref": profile_idref,
            "targets": targets,
            "fail_count": rule_counts.get("fail", 0),
            "failed_rule_ids": [item for item in fail_ids if item],
            "rule_counts": rule_counts,
        })

    if not matches:
        raise AnsibleFilterError(
            "No TestResult matches profile '{}' and target '{}'.".format(
                profile_id, inventory_hostname
            )
        )

    matches.sort(
        key=lambda item: (
            item["end_time"],
            item["id"],
        )
    )
    selected = matches[-1]
    if not selected["id"]:
        raise AnsibleFilterError("The matching TestResult has no id attribute.")
    return selected


def openscap_oval_summary(oval_xml):
    true_ids = []
    counts = {}
    root_tag = None
    try:
        for event, element in ET.iterparse(
            BytesIO(oval_xml.encode("utf-8")),
            events=("start", "end"),
        ):
            if event == "start" and root_tag is None:
                root_tag = element.tag
            if event == "end":
                if _local_name(element.tag) == "definition":
                    result = element.attrib.get("result")
                    if result is not None:
                        counts[result] = counts.get(result, 0) + 1
                        if result == "true":
                            true_ids.append(
                                element.attrib.get("definition_id")
                                or element.attrib.get("id")
                                or ""
                            )
                element.clear()
    except ET.ParseError as exc:
        raise AnsibleFilterError("OVAL XML is malformed: {}".format(exc))

    root_namespace = root_tag[1:].split("}", 1)[0] if root_tag and root_tag.startswith("{") else ""
    if root_namespace != OVAL_RESULTS_NAMESPACE or _local_name(root_tag or "") != "oval_results":
        raise AnsibleFilterError(
            "The XML is not an OVAL 5 results document "
            "(expected root oval_results in {}).".format(OVAL_RESULTS_NAMESPACE)
        )

    return {
        "true_count": counts.get("true", 0),
        "true_definition_ids": [item for item in true_ids if item],
        "definition_counts": counts,
    }


def openscap_playbook_summary(playbook_yaml):
    if not playbook_yaml or not playbook_yaml.strip():
        return {
            "valid": True,
            "has_play": False,
            "play_count": 0,
            "task_count": 0,
        }
    if yaml is None:
        raise AnsibleFilterError("PyYAML is required to validate generated remediation YAML.")
    try:
        document = yaml.safe_load(playbook_yaml)
    except yaml.YAMLError as exc:
        raise AnsibleFilterError("Generated remediation YAML is malformed: {}".format(exc))

    if document is None:
        return {
            "valid": True,
            "has_play": False,
            "play_count": 0,
            "task_count": 0,
        }
    if not isinstance(document, list):
        raise AnsibleFilterError("Generated remediation YAML must contain a list of plays.")

    task_count = 0
    play_count = 0
    for play in document:
        if not isinstance(play, dict):
            raise AnsibleFilterError("Generated remediation YAML contains an invalid play.")
        play_count += 1
        task_count += len(play.get("tasks", []) or [])
        task_count += len(play.get("pre_tasks", []) or [])
        task_count += len(play.get("post_tasks", []) or [])
        task_count += len(play.get("handlers", []) or [])

    return {
        "valid": True,
        "has_play": play_count > 0,
        "play_count": play_count,
        "task_count": task_count,
    }


def openscap_extract_tasks(playbook_yaml):
    if yaml is None:
        raise AnsibleFilterError("PyYAML is required to extract remediation tasks.")
    try:
        document = yaml.safe_load(playbook_yaml)
    except yaml.YAMLError as exc:
        raise AnsibleFilterError("Generated remediation YAML is malformed: {}".format(exc))
    if not isinstance(document, list):
        raise AnsibleFilterError("Generated remediation YAML must contain a list of plays.")

    tasks = []
    for play in document:
        if not isinstance(play, dict):
            raise AnsibleFilterError("Generated remediation YAML contains an invalid play.")
        tasks.extend(play.get("pre_tasks", []) or [])
        tasks.extend(play.get("tasks", []) or [])
        tasks.extend(play.get("post_tasks", []) or [])
    return yaml.safe_dump(tasks, sort_keys=False, default_flow_style=False)


class FilterModule(object):
    def filters(self):
        return {
            "openscap_test_result": openscap_test_result,
            "openscap_oval_summary": openscap_oval_summary,
            "openscap_playbook_summary": openscap_playbook_summary,
            "openscap_extract_tasks": openscap_extract_tasks,
        }
