"""Offline and read-only diagnosis of explicitly exported Kubernetes rollout evidence."""
import argparse
import json
import pathlib
import sys

MAX_BYTES = 2 * 1024 * 1024
MAX_OBJECTS = 1000

REASONS = {
    "ErrImagePull": "image_pull",
    "ImagePullBackOff": "image_pull",
    "InvalidImageName": "image_pull",
    "CreateContainerConfigError": "container_config",
    "OOMKilled": "memory",
    "FailedScheduling": "scheduling",
    "CrashLoopBackOff": "application_restart",
}
HINTS = {
    "image_pull": "Сопоставить новый тег образа и политику загрузки с рабочим релизом.",
    "container_config": "Проверить наличие объектов конфигурации, на которые ссылается контейнер.",
    "memory": "Сравнить лимит памяти с потреблением при старте и предыдущим релизом.",
    "scheduling": "Сверить запросы ресурсов и ограничения размещения с доступной ёмкостью.",
    "application_restart": "Посмотреть код выхода и обезличенный лог предыдущего запуска; сам цикл перезапуска не объясняет причину.",
    "probe": "Сопоставить тип проверки, порт и время запуска с конфигурацией рабочего релиза.",
}
CONFIG_FIELDS = {
    "image": {"image_pull"},
    "memory_limit": {"memory"},
    "config_ref": {"container_config"},
    "readiness_probe": {"probe"},
    "liveness_probe": {"probe", "application_restart"},
    "startup_probe": {"probe", "application_restart"},
    "resource_requests": {"scheduling"},
    "node_selector": {"scheduling"},
    "tolerations": {"scheduling"},
}
RANK = {"application_restart": 0, "probe": 1, "scheduling": 2, "memory": 3,
        "container_config": 4, "image_pull": 5}

def objects(bundle, field):
    arr = bundle.get(field, [])
    if not isinstance(arr, list) or len(arr) > MAX_OBJECTS or any(not isinstance(x, dict) for x in arr):
        raise ValueError(f"Недопустимый список: {field}")
    return arr

def text_field(value):
    return value if isinstance(value, str) else ""

def classify(bundle):
    if not isinstance(bundle, dict):
        raise ValueError("Ожидается объект JSON.")
    target = text_field(bundle.get("target"))
    if not target or len(target) > 160:
        raise ValueError("Укажи target: единый идентификатор приложения, максимум 160 символов.")
    # Exporter/user must set target for each observation. Never infer ownership from a message.
    candidates = {}
    def note(code, ref):
        candidates.setdefault(code, []).append(ref)

    for i, e in enumerate(objects(bundle, "events")):
        if e.get("target") != target:
            continue
        reason = text_field(e.get("reason"))
        if reason in REASONS:
            note(REASONS[reason], f"events[{i}].reason")
        elif reason == "Unhealthy" and e.get("probe") in ("readiness", "liveness", "startup"):
            note("probe", f"events[{i}].probe")

    for i, s in enumerate(objects(bundle, "containers")):
        if s.get("target") != target:
            continue
        for field in ("waiting", "terminated", "previous_terminated"):
            reason = text_field(s.get(field))
            if reason in REASONS:
                note(REASONS[reason], f"containers[{i}].{field}")

    analyses = []
    changes = objects(bundle, "changes")
    for code, refs in sorted(candidates.items(), key=lambda c: -RANK[c[0]]):
        corroborating = []
        for i, entry in enumerate(changes):
            if entry.get("target") != target:
                continue
            field = text_field(entry.get("field"))
            if field in CONFIG_FIELDS and code in CONFIG_FIELDS[field] and entry.get("changed") is True:
                corroborating.append(f"changes[{i}].field:{field}")
        observations = sorted(set(refs))
        analyses.append({"signal": code, "confidence": "symptom_only" if code == "application_restart"
                         else "corroborated" if corroborating else "observed",
                         "observations": observations, "matching_changes": corroborating,
                         "check_next": HINTS[code]})
    status = ("insufficient_evidence" if not analyses else
              "symptom_only" if len(analyses) == 1 and analyses[0]["signal"] == "application_restart" else
              "multiple_signals" if sum(x["signal"] != "application_restart" for x in analyses) > 1 else "finding")
    return {"status": status, "findings": analyses,
            "note": "Сигнал и изменение конфигурации не доказывают причинность. Значения и сырые сообщения не включены."}

def markdown(report):
    titles = {"insufficient_evidence": "Данных недостаточно", "finding": "Найден диагностический сигнал",
              "symptom_only": "Зафиксирован симптом, причина неизвестна", "multiple_signals": "Несколько возможных объяснений"}
    lines = ["# Разбор сбоя деплоя", "", titles[report["status"]], ""]
    for f in report["findings"]:
        lines += [f"## {f['signal']}", f"- Уровень: {f['confidence']}",
                  "- Свидетельства: " + ", ".join(f["observations"]),
                  "- Связанные изменения: " + (", ".join(f["matching_changes"]) or "нет"),
                  "- Что проверить: " + f["check_next"], ""]
    if not report["findings"]:
        lines += ["Нужны события или состояния контейнеров именно этого релиза/приложения.", ""]
    return "\n".join(lines + [report["note"], ""])

def unique_object(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("JSON содержит повторяющееся поле.")
        result[key] = value
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=pathlib.Path)
    parser.add_argument("--format", choices=("json", "md"), default="md")
    args = parser.parse_args()
    try:
        # Bounded read; input is data only. No shell, outbound network, or cluster API.
        if not args.bundle.is_file():
            raise ValueError("Нужен обычный локальный файл.")
        with args.bundle.open("rb") as f:
            raw = f.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("Файл больше 2 МиБ.")
        payload = json.loads(raw, object_pairs_hook=unique_object)
        result = classify(payload)
    except json.JSONDecodeError:
        print("Ошибка: входной файл не является корректным JSON.", file=sys.stderr)
        return 2
    except (UnicodeError, RecursionError, OSError):
        print("Ошибка: не удалось прочитать входной JSON.", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2) if args.format == "json"
          else markdown(result), end="\n" if args.format == "json" else "")
    return 0
if __name__ == "__main__":
    sys.exit(main())
