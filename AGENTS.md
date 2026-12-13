# Working here

- Keep changes small and direct. Refactor when it simplifies current behavior.
  Add abstractions, dependencies, and configuration only for a concrete need.
- Keep responses, documentation, comments, and commit messages brief and plain.
  Only document decisions, reasons, and constraints that the code cannot show.
- Keep HTTPS handling in the application and long-lived private keys in a
  separate process.
- Test observable behavior and consequential state changes, including failures.
  Extend existing suites and fixtures. Keep assertions focused on the behavior
  under test, so harmless implementation changes do not require test rewrites.
