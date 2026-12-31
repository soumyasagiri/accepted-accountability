# Contributing

Counterexamples are the most useful contribution: a case where an old key still works, a hidden helper resumes, or a legitimate helper is locked out.

**To report a problem,** open an issue with the steps or a short test that shows it. If the problem is in the proofs, name the theorem.

**To change the code,** open a pull request that includes a test. Before sending it, run:

    pip install -r requirements.txt
    python3 -m unittest test_protocol test_controls
    python3 model.py

If the change affects the protocol itself, say which statement in `PAPER.md` or theorem in `proofs/Accountability.v` it touches.

**To discuss the Internet-Draft,** use an issue here or the IETF WIMSE mailing list, wimse@ietf.org.

If you used an AI assistant, say so, and be ready to explain the change yourself. Please be respectful and keep criticism on the work.
