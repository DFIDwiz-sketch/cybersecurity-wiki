"use strict";

// Synthetic epoch seconds relative to 12:00 UTC. No Splunk connection.
const events = [
  { id: "on-time", eventTime: 20, indexTime: 36, relayTime: 30 },
  { id: "late-old-event", eventTime: -240, indexTime: 55, relayTime: 49 },
  { id: "previous-index-window", eventTime: -85, indexTime: -1, relayTime: -10 },
  { id: "future-event-stamp", eventTime: 100, indexTime: 40, relayTime: null },
  { id: "at-start", eventTime: -5, indexTime: 0, relayTime: null },
  { id: "at-end", eventTime: 50, indexTime: 60, relayTime: 52 },
];

const inWindow = (value, start, end) => value >= start && value < end;

function ids(rows) {
  return rows.map(({ id }) => id);
}

function expect(label, actual, expected) {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(label + ": expected " + JSON.stringify(expected) +
      ", got " + JSON.stringify(actual));
  }
  console.log(label + ": " + JSON.stringify(actual));
}

const indexed = events.filter(row => inWindow(row.indexTime, 0, 60));
const eventTime = events.filter(row => inWindow(row.eventTime, 0, 60));
const intersection = indexed.filter(row => inWindow(row.eventTime, 0, 60));
const late = indexed.find(row => row.id === "late-old-event");
const future = indexed.find(row => row.id === "future-event-stamp");

expect("Index window", ids(indexed),
  ["on-time", "late-old-event", "future-event-stamp", "at-start"]);
expect("Event window", ids(eventTime), ["on-time", "at-end"]);
expect("Both windows", ids(intersection), ["on-time"]);
expect("Late difference in seconds", late.indexTime - late.eventTime, 295);
expect("Relay to index in seconds", late.indexTime - late.relayTime, 6);
expect("Negative apparent lag", future.indexTime - future.eventTime, -60);
expect("Left boundary included", indexed.some(row => row.id === "at-start"), true);
expect("Right boundary excluded", indexed.some(row => row.id === "at-end"), false);
console.log("8 synthetic checks passed");
