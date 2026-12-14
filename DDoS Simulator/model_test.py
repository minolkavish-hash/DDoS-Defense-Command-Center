
import time
import pandas as pd


def _test_once(model_bundle):

    model = model_bundle["model"]
    encoder = model_bundle["label_encoder"]
    features = list(model_bundle["feature_names"])
    scaler = model_bundle.get("scaler")

    # Synthetic input for functionality testing
    sample = {feature: 0.0 for feature in features}

    frame = pd.DataFrame([sample], columns=features)

    start_time = time.perf_counter()

    if scaler is not None:
        frame = pd.DataFrame(
            scaler.transform(frame),
            columns=features
        )

    prediction = int(model.predict(frame)[0])
    probabilities = model.predict_proba(frame)[0]

    label = encoder.inverse_transform([prediction])[0]

    processing_time = (
        time.perf_counter() - start_time
    ) * 1000

    top_indices = probabilities.argsort()[::-1][:3]

    top_predictions = []

    for index in top_indices:
        class_id = int(model.classes_[index])
        class_name = encoder.inverse_transform([class_id])[0]

        top_predictions.append({
            "label": str(class_name),
            "confidence": round(
                float(probabilities[index]) * 100, 2
            )
        })

    return {
        "status": "completed",
        "test_type": "synthetic_model_test",
        "features": len(features),
        "model": "Random Forest",
        "prediction": str(label),
        "confidence": round(
            float(max(probabilities)) * 100, 2
        ),
        "processing_time_ms": round(processing_time, 3),
        "top_predictions": top_predictions,
        "network_traffic_generated": False
    }


def test_model(model_bundle):
    """Repeat the same synthetic input five times; preserve the existing API."""
    runs = [_test_once(model_bundle) for _ in range(5)]
    timings = [run["processing_time_ms"] for run in runs]
    result = dict(runs[-1])
    result.update({
        "benchmark_runs": len(runs),
        "average_processing_time_ms": round(sum(timings) / len(timings), 3),
        "min_processing_time_ms": min(timings),
        "max_processing_time_ms": max(timings),
        "prediction_consistent": len({run["prediction"] for run in runs}) == 1,
        "benchmark_scope": "Repeated identical zero-valued synthetic input; not detection accuracy"
    })
    return result
