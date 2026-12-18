# STPA: how RefineID analyses hazards

STPA (System-Theoretic Process Analysis) is the hazard and security
analysis RefineID uses for design. This document states the method and
policy. Actual analyses live under `Documentation/security/` (for
example [stpa-rapp.md](../security/stpa-rapp.md) and
[stpa-build-and-notifications.md](../security/stpa-build-and-notifications.md)
in `core`, and platform-only analyses in their own platform repositories).

## What STPA is

Most hazard analyses ask which component can fail. STPA asks how the
system can be controlled unsafely even when nothing breaks. It treats
safety and security as control problems: a loss happens when a
controller (a person, app, OS, or protocol peer) issues an unsafe
control action or fails to issue a needed one — usually because feedback
was missing, late, or misleading.

STPA comes from STAMP (System-Theoretic Accident Model and Processes),
Nancy Leveson's accident model. It catches what component-level threat
lists miss: parts that each work as specified but interact badly, wrong
requirements, and people or software misled by bad feedback.

## The four steps

1. **Define purpose.** Name real losses a stakeholder could suffer
   (`L-1`, `L-2`, ...), the system-level hazards (`H-1`, `H-2`, ...)
   that lead to them, and the system-level constraints that prevent each
   hazard.
2. **Model the control structure.** Map controllers, control actions,
   feedback loops, actuators, sensors, and controlled processes. Look
   first for missing, late, or misleading feedback.
3. **Identify unsafe control actions (`UCA-1`, ...).** For each control
   action, identify contexts where it is unsafe when:
   - not provided when needed (`N`);
   - provided when it leads to a hazard (`P`);
   - provided too early, too late, or out of order (`T`);
   - stopped too soon or applied too long (`D`).
4. **Identify loss scenarios and controller constraints (`CC-1`, ...).**
   For each UCA, find why a controller would issue it (wrong process
   model, bad feedback, timing) and why a safe control action could fail
   in execution. Derive the controller constraints that close each UCA.

## Project rules

- **Sized to the change:** a small design change states its STPA in the
  PR; a change to a control structure updates the STPA record; changes
  with no control action or feedback need no STPA ceremony.
- **Real losses and hazards only:** do not invent threats to fill a
  table. A few real losses beat a long list.
- **Never reuse IDs:** `L`, `H`, `UCA`, and `CC` numbers increase
  monotonically within a record and are never reassigned.
- **State what currently holds:** keep the record focused on active
  constraints (present state, not change history).
- **Safety and security together:** model attackers as another source of
  unsafe control actions and misleading feedback in the same structure
  (Young and Leveson 2014).

## References

- Nancy G. Leveson. *Engineering a Safer World: Systems Thinking Applied
  to Safety.* MIT Press, 2011. ISBN 978-0-262-01662-9.
  <https://doi.org/10.7551/mitpress/8179.001.0001>
- Nancy G. Leveson and John P. Thomas. *STPA Handbook.* MIT, March 2018.
  <http://mit.edu/psas>
- Nancy G. Leveson. "A new accident model for engineering safer systems."
  *Safety Science* 42(4), 2004, pp. 237–270.
  <https://doi.org/10.1016/S0925-7535(03)00047-X>
- John P. Thomas. *Extending and automating a systems-theoretic hazard
  analysis for requirements generation and analysis.* PhD thesis, MIT,
  2013. <https://dspace.mit.edu/handle/1721.1/81055>
- William Young and Nancy G. Leveson. "An integrated approach to safety
  and security based on systems theory." *Communications of the ACM*
  57(2), 2014, pp. 31–35. <https://doi.org/10.1145/2556938>
