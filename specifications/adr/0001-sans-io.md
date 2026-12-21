# ADR 0001: Sans-I/O protocol core

Status: accepted for phase 01.

The core accepts explicit events and emits actions. The caller owns I/O and time. This supports deterministic simulation and permits multiple future runtime adapters. The caller is responsible for making progress, ordering events and applying backpressure.
