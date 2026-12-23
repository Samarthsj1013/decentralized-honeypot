import test from "node:test";
import assert from "node:assert/strict";

import { dispatchTelemetryFrame, getActualServiceState } from "./api.js";

test("deployment UI uses actual listener status and does not infer it from catalog state", () => {
  assert.equal(getActualServiceState({ state: "active" }), "not reported");
  assert.equal(getActualServiceState({ state: "active", actual_service: { state: "stopped" } }), "stopped");
  assert.equal(getActualServiceState({ actual_service: { state: "active" } }), "active");
  assert.equal(getActualServiceState({ actual_service: { state: "unknown" } }), "not reported");
});

test("profile analysis SSE frames trigger a profile refresh handler", () => {
  let received;
  dispatchTelemetryFrame("profiles", '{"state":"completed","profiles_updated":1}', {
    onProfiles: (payload) => { received = payload; },
  });
  assert.deepEqual(received, { state: "completed", profiles_updated: 1 });
});

test("malformed profile SSE frames are ignored", () => {
  let called = false;
  dispatchTelemetryFrame("profiles", "{not-json", {
    onProfiles: () => { called = true; },
  });
  assert.equal(called, false);
});

test("sensor heartbeat SSE frames trigger a safe status refresh handler", () => {
  let received;
  dispatchTelemetryFrame("sensor", '{"source_system":"cowrie","sensor_id":"lab-01","status":"recent"}', {
    onSensor: (payload) => { received = payload; },
  });
  assert.deepEqual(received, { source_system: "cowrie", sensor_id: "lab-01", status: "recent" });
});
