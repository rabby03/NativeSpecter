from nativespecter.evidence import enrich_paths, label_template


def test_enrichment_marks_call_graph_flow_unproven():
    paths = [{
        "nodes": ["source", "context", "sink"],
        "source": {"symbol": "source", "api": "InputConnection.getTextAfterCursor", "api_domain": "java_api"},
        "sink": {"symbol": "sink", "api": "FileOutputStream.write", "taint_parameter": "data"},
    }]
    result = enrich_paths(
        paths,
        {"context": {"strings": ["key.txt"], "urls": [], "instructions": []}},
        {"permissions": ["BIND_INPUT_METHOD"], "components": []},
    )
    assert result[0]["data_flow"]["proven"] is False
    assert result[0]["data_flow"]["sink_argument"] == "data"
    assert "key.txt" in result[0]["sink_evidence"]["file_names"]
    assert result[0]["boundary_evidence"]["data_leaves_app"] is False


def test_label_template_is_unlabeled():
    labels = label_template([{"source": {"symbol": "s"}, "sink": {"symbol": "k"}}])
    assert labels["labels"][0]["label"] == "unlabeled"


def test_label_template_accepts_training_label():
    labels = label_template(
        [{"source": {"symbol": "s"}, "sink": {"symbol": "k"}}],
        "malicious",
    )
    assert labels["training_sample"] is True
    assert labels["sample_label"] == "malicious"
    assert labels["labels"][0]["label"] == "malicious"


def test_label_template_accepts_class_and_family():
    labels = label_template(
        [{"source": {"symbol": "s"}, "sink": {"symbol": "k"}}],
        "malicious",
        "spyware",
        "credential-theft",
    )
    assert labels["sample_class"] == "spyware"
    assert labels["sample_family"] == "credential-theft"
    assert labels["labels"][0]["class"] == "spyware"
    assert labels["labels"][0]["family"] == "credential-theft"


def test_class_or_family_marks_sample_as_user_supplied():
    labels = label_template([], sample_family="credential-theft")
    assert labels["training_sample"] is True
    assert labels["label_source"] == "user_supplied_cli"
