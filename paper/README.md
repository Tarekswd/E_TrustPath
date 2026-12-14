# Paper: Who Has to Deploy? Partial Deployment of Trust-Aware Path Selection on the AS Topology

Manuscript prepared for IEEE Transactions on Network and Service Management (preprint; not yet peer reviewed).
All results are simulated with E-TrustPath (this repository); every number cites a file under `../results/`.

Build (MiKTeX or TeX Live):

    pdflatex main && bibtex main && pdflatex main && pdflatex main

Figures: `python make_figs.py` regenerates `figs/*.pdf` from `../results/`.
