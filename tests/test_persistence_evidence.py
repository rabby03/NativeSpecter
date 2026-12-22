from nativespecter.evidence import (
    classify_persistence_capability, enrich_paths, score_persistence_capability,
)


def test_local_storage_is_not_runtime_persistence():
    evidence = classify_persistence_capability({
        "api": "FileOutputStream.write",
        "symbol": "FileOutputStream.write",
        "category": "java_file_persistence",
        "boundary": "private_file",
    })
    assert evidence["present"] is False


def test_scheduled_work_is_runtime_persistence():
    evidence = classify_persistence_capability({
        "api": "Java_BackgroundWork_schedule",
        "symbol": "WorkManager.enqueue",
        "category": "adware_background_persistence",
        "boundary": "process_persistence",
        "confidence": "medium",
    })
    assert evidence["present"] is True
    assert evidence["score"] == 45


def test_boot_persistence_with_context_is_stronger_but_separate():
    path = {
        "nodes": ["BOOT_COMPLETED", "WorkManager.enqueue"],
        "source": {"symbol": "BOOT_COMPLETED", "category": "boot_event"},
        "sink": {
            "symbol": "WorkManager.enqueue",
            "category": "scheduled_work",
            "boundary": "process_persistence",
            "confidence": "high",
        },
    }
    evidence = score_persistence_capability(path)
    assert evidence["score"] == 70
    assert evidence["contextual"] is True


def test_enrichment_carries_persistence_evidence():
    result = enrich_paths([{
        "nodes": ["boot", "AlarmManager.setExact"],
        "source": {"symbol": "boot", "category": "boot_event"},
        "sink": {"symbol": "AlarmManager.setExact", "category": "scheduled_work",
                  "boundary": "process_persistence"},
    }])[0]
    assert result["persistence_evidence"]["present"] is True
