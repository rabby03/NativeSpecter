from pathlib import Path
import textwrap

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.backends.backend_pdf import PdfPages
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch


OUT = Path(__file__).with_name("NativeSpecter_Process_and_Literature_Review.pdf")
BLUE = "#123B63"
CYAN = "#DCEFF7"
GREEN = "#E2F2E8"
ORANGE = "#FFF0D8"
RED = "#F9E0E0"
GRAY = "#53606B"


def page(pdf, title, subtitle=None):
    fig = plt.figure(figsize=(8.5, 11), facecolor="white")
    fig.text(0.07, 0.955, title, fontsize=18, weight="bold", color=BLUE)
    if subtitle:
        fig.text(0.07, 0.93, subtitle, fontsize=9, color=GRAY)
    fig.text(0.07, 0.035, "NativeSpecter — process description and literature review", fontsize=7, color=GRAY)
    return fig


def text_page(pdf, title, sections):
    fig = page(pdf, title)
    y = 0.875
    for heading, body in sections:
        fig.text(0.07, y, heading, fontsize=12, weight="bold", color=BLUE)
        y -= 0.028
        for paragraph in body.split("\n"):
            if not paragraph:
                y -= 0.012
                continue
            lines = textwrap.wrap(paragraph, width=102)
            for line in lines:
                fig.text(0.075, y, line, fontsize=9.3, color="#1F2933")
                y -= 0.020
            y -= 0.008
        y -= 0.014
    pdf.savefig(fig, bbox_inches="tight")
    plt.close(fig)


def box(ax, x, y, w, h, label, color=CYAN, size=9):
    patch = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.012,rounding_size=0.02",
                           linewidth=1, edgecolor=BLUE, facecolor=color)
    ax.add_patch(patch)
    ax.text(x + w / 2, y + h / 2, label, ha="center", va="center", fontsize=size, wrap=True)


def arrow(ax, x1, y1, x2, y2):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>", mutation_scale=12,
                                 linewidth=1.2, color=BLUE))


def architecture_page(pdf):
    fig = page(pdf, "NativeSpecter architecture", "The implemented procedure for APK and native-library analysis")
    ax = fig.add_axes([0.08, 0.18, 0.84, 0.68])
    ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off")
    box(ax, .05, .78, .25, .11, "APK input\nDEX + manifest + .so", GREEN)
    box(ax, .38, .83, .25, .10, "Androguard\nJava/Dex graph", CYAN)
    box(ax, .38, .65, .25, .10, "ELF inspection\nimports/exports", CYAN)
    box(ax, .38, .47, .25, .10, "Radare2/ELF\nfunctions/edges", CYAN)
    box(ax, .70, .65, .25, .10, "sources.json\nsinks.json", ORANGE)
    box(ax, .70, .45, .25, .10, "API/JNI/Bionic/\nSQLite/HAL matching", ORANGE)
    box(ax, .37, .25, .27, .10, "Merged call graph\nJava + native", GREEN)
    box(ax, .37, .07, .27, .10, "Candidate paths\nsource → context → sink", RED)
    arrow(ax, .30, .835, .38, .88); arrow(ax, .30, .80, .38, .70)
    arrow(ax, .505, .83, .505, .75); arrow(ax, .505, .65, .505, .57)
    arrow(ax, .63, .70, .70, .70); arrow(ax, .825, .65, .825, .55)
    arrow(ax, .70, .49, .64, .31); arrow(ax, .505, .47, .505, .35)
    arrow(ax, .505, .25, .505, .17)
    fig.text(.09, .12, "Figure 1. NativeSpecter uses separate Java and native recovery stages, then merges their nodes and edges before source/sink path search.", fontsize=8, color=GRAY)
    pdf.savefig(fig, bbox_inches="tight")
    plt.close(fig)


def algorithm_page(pdf):
    fig = page(pdf, "Implemented algorithms", "Pseudocode corresponding to the current repository")
    code = """ALGORITHM AnalyzeAPK(apk, output):
  libraries ← ExtractNativeLibraries(apk)
  java ← AnalyzeDexAndManifest(apk)
  functions ← java.functions; edges ← java.edges
  findings ← MatchInventory(functions)

  for each library in libraries:
      elf ← InspectELF(library)
      native ← RecoverNativeFunctionsAndEdges(library)
      findings += MatchInventory(native.functions, elf.imports, elf.exports)
      functions += Prefix(native.functions, abi, library)
      edges += Prefix(native.edges, abi, library)

  graph ← BuildDirectedCallGraph(functions, edges)
  paths ← []
  for each source in graph.sources:
      contexts ← Descendants(reverse(graph), source) ∪ {source}
      for each sink in graph.sinks:
          common ← contexts ∩ Ancestors(graph, sink)
          for each c in common:
              paths += Shortest(GraphPath(source, c) + GraphPath(c, sink))
  paths ← OneShortestPathPerSourceSinkPair(paths)
  ExportJSONDotHTML(paths, findings, graph, output)
  return candidate paths (not proven byte-level flows)"""
    fig.text(.08, .84, code, family="monospace", fontsize=8.2, va="top", color="#17202A",
             bbox=dict(boxstyle="round,pad=.7", facecolor="#F4F7FA", edgecolor="#B8C5D1"))
    fig.text(.08, .36, "Inventory matching", fontsize=12, weight="bold", color=BLUE)
    body = ("The matcher normalizes ELF version suffixes, Java/Dalvik descriptors, inner-class spellings, "
            "JNI exports, and aliases. A finding records the matched API, library, category, confidence, "
            "and context requirement. The graph phase intentionally does not claim that bytes flow from "
            "the source arguments to the sink arguments.")
    fig.text(.08, .325, "\n".join(textwrap.wrap(body, 105)), fontsize=9.4, va="top")
    fig.text(.08, .18, "Complexity note", fontsize=12, weight="bold", color=BLUE)
    body = ("The path search is bounded by a configurable cutoff and maximum path count. It is therefore a "
            "scalable candidate-finding stage, not a sound whole-program taint solver. Native backend recovery, "
            "stripped symbols, indirect calls, reflection, callbacks, and JNI registration can affect coverage.")
    fig.text(.08, .145, "\n".join(textwrap.wrap(body, 105)), fontsize=9.4, va="top")
    pdf.savefig(fig, bbox_inches="tight")
    plt.close(fig)


def comparison_page(pdf):
    fig = page(pdf, "Literature position", "Representative work reviewed for the implemented process")
    rows = [
        ("FlowDroid", "Lifecycle-aware, context/flow/field/object-sensitive Android taint analysis", "Java/Dalvik taint precision"),
        ("Amandroid", "Flow/context-sensitive points-to, data dependence, and ICC analysis", "General Android security analysis"),
        ("IccTA", "Inter-component communication modeled for privacy-flow tracking", "ICC discontinuities"),
        ("DroidSafe", "Comprehensive Android runtime/API model and explicit-flow analysis", "Framework semantics and callbacks"),
        ("SuSi", "Machine-learning classification of Android source and sink methods", "Inventory generation"),
        ("JN-SAF", "JNI/NDK-aware inter-language points-to and data-flow analysis", "Java/native boundary"),
        ("JuCify", "Native call graph merged into bytecode/Jimple unified model", "Unified Java/native representation"),
        ("Going Native", "Large-scale native-code measurement and native sandbox policy", "Native-code prevalence and behavior"),
        ("DroidNative", "Native-code malware detection using semantic/control-flow patterns", "Malware hidden in native code"),
        ("TaintBench / tool studies", "Real-world benchmarking and controlled comparison of Android taint tools", "Evaluation and reproducibility"),
    ]
    x0, y0 = .07, .87
    fig.text(x0, y0, "Work", weight="bold", color=BLUE, fontsize=9); fig.text(.25, y0, "Core procedure", weight="bold", color=BLUE, fontsize=9); fig.text(.72, y0, "Relevance here", weight="bold", color=BLUE, fontsize=9)
    y = y0 - .035
    for i, (name, procedure, relevance) in enumerate(rows):
        if i % 2 == 0:
            fig.add_artist(plt.Rectangle((.06, y-.018), .88, .052, transform=fig.transFigure, color="#F4F7FA", zorder=-1))
        fig.text(x0, y, name, fontsize=8.1, weight="bold")
        fig.text(.25, y, "\n".join(textwrap.wrap(procedure, 58)), fontsize=7.8, va="top")
        fig.text(.72, y, "\n".join(textwrap.wrap(relevance, 30)), fontsize=7.8, va="top")
        y -= .073 if len(textwrap.wrap(procedure, 58)) > 1 else .058
    fig.text(.07, .095, "This is a targeted review of the literature most directly connected to Android source/sink analysis, ICC, native code, JNI, malware, and evaluation. It is not a claim of exhaustive coverage of every Android-analysis publication.", fontsize=8.2, color=GRAY)
    pdf.savefig(fig, bbox_inches="tight")
    plt.close(fig)


def paper_comparison_pages(pdf):
    comparisons = [
        ("FlowDroid", "FlowDroid performs lifecycle-aware, context-sensitive, flow-sensitive, field-sensitive, and object-sensitive Java/Dalvik taint analysis. It follows sensitive data from configured sources to configured sinks.", "NativeSpecter uses the same source/sink vocabulary and reports candidate routes, but it does not currently implement FlowDroid's precise taint propagation, lifecycle model, field/object sensitivity, or IFDS-style solver. NativeSpecter adds native ELF, JNI, Bionic/Linux, and HAL coverage.", "Complementary: FlowDroid is stronger for Java data-flow proof; NativeSpecter is broader across native boundaries."),
        ("Amandroid", "Amandroid computes flow- and context-sensitive points-to information, data dependencies, data-flow graphs, and inter-component communication flows for Android applications.", "NativeSpecter currently builds a call graph and searches source/context/sink reachability. It records context requirements but does not compute points-to facts, object identities, data-dependence graphs, or sound ICC data flow.", "Amandroid supplies deeper Java/ICC semantics; NativeSpecter supplies lower-level native/JNI/HAL inventory coverage."),
        ("IccTA", "IccTA reconstructs Android inter-component communication and propagates taint across component boundaries to detect privacy leaks.", "NativeSpecter merges Java and native graph fragments, but does not yet reconstruct or normalize all Android ICC channels, intents, extras, lifecycle callbacks, or inter-app communication semantics.", "IccTA solves component discontinuities; NativeSpecter solves Java/native artifact discontinuities at candidate-call-graph level."),
        ("DroidSafe", "DroidSafe builds a comprehensive semantic model of Android APIs and runtime behavior, including callbacks, lifecycle behavior, aliases, and native-method models, then performs explicit information-flow analysis.", "NativeSpecter relies on API aliases and inventory metadata rather than a complete Android runtime semantic model. Its result is a candidate path and explicitly warns that byte-level propagation is unproven.", "DroidSafe prioritizes framework semantic precision; NativeSpecter prioritizes extensible defensive coverage of native and malware behaviors."),
        ("SuSi", "SuSi automatically classifies Android framework methods as sources, sinks, or neither and groups them into semantic categories.", "NativeSpecter follows the categorized-inventory idea, but its inventory is manually curated and extends beyond Java framework APIs into JNI, ELF/Bionic/Linux, SQLite, crypto, Binder, HAL, and malware-family records.", "SuSi can help generate or refresh Java inventory candidates; NativeSpecter provides a wider cross-layer catalog."),
        ("JN-SAF", "JN-SAF models JNI and NDK behavior and computes context-sensitive inter-language points-to and data-flow information using summary-based bottom-up analysis.", "NativeSpecter explicitly models Java-to-native and native-to-Java records and merges graphs, but does not yet compute inter-language points-to facts, native summaries, or argument-level taint propagation.", "JN-SAF is the closest algorithmic reference for proof-level Java/native flow; NativeSpecter is currently a broader candidate-discovery implementation."),
        ("JuCify", "JuCify recovers cross-language invocations, builds native and bytecode call graphs, merges them, and generates heuristic Jimple statements so existing Java analyzers can analyze native-connected paths.", "NativeSpecter similarly merges Java and native call graphs and makes JNI boundaries visible, but does not generate Jimple, instrument methods, or delegate the unified model to FlowDroid/Soot analyses.", "JuCify provides a unified analyzable intermediate representation; NativeSpecter provides a lighter graph and inventory workflow."),
        ("Going Native", "Going Native measures native-code use at large scale with static discovery and dynamic execution monitoring, including system calls, JNI calls, Binder transactions, library loading, and Java/native interactions. It also studies native sandbox policies.", "NativeSpecter is static and per-sample: it recovers symbols/graphs and reports candidate paths without executing the app or generating a sandbox policy.", "Going Native provides empirical behavior and policy-generation evidence; NativeSpecter provides static triage and explainable source/sink paths."),
        ("DroidNative", "DroidNative detects malware through native-level semantic/control-flow signatures designed to remain useful under obfuscation. It can analyze bytecode after conversion to a native representation, but its central output is malware classification.", "NativeSpecter does not currently learn or compare DroidNative-style behavioral signatures. It identifies matched APIs and candidate source-to-sink call routes across Java, JNI, native, and HAL layers.", "DroidNative is a classifier/signature detector; NativeSpecter is a cross-layer candidate-flow inspector."),
        ("NativeGuard", "NativeGuard is a protection/sandboxing approach that isolates or constrains third-party native libraries and limits their privileges and interaction with the Java process.", "NativeSpecter is an analysis tool, not an enforcement mechanism. It can identify operations that would be useful inputs to a sandbox policy, but it does not isolate native code or block execution.", "NativeGuard enforces restrictions at runtime; NativeSpecter supplies pre-enforcement evidence."),
        ("RAICC", "RAICC models atypical Android inter-component communication links that conventional ICC analyses may miss, improving discovery of hidden component paths.", "NativeSpecter does not yet implement RAICC's atypical ICC modeling. Its analogous extension point is the inventory and graph layer, where Binder/HAL/JNI aliases can expose nonstandard boundaries.", "RAICC improves Android component connectivity; NativeSpecter improves Java/native/platform connectivity."),
        ("TaintBench", "TaintBench provides real-world malware benchmarks for evaluating Android taint-analysis tools and highlights the importance of realistic datasets and reproducible configurations.", "NativeSpecter currently has no equivalent labeled benchmark or precision/recall evaluation. Its generated reports and explicit warnings are suitable artifacts for building such a benchmark.", "TaintBench is evaluation infrastructure; NativeSpecter is the analysis pipeline to be evaluated."),
        ("Android taint-tool comparison studies", "Comparative studies of FlowDroid, Amandroid, DroidSafe, IccTA, and related tools show that results vary with framework modeling, reflection, ICC handling, configuration, benchmark choice, and tool maintenance.", "NativeSpecter addresses a different coverage gap by making native and JNI behavior explicit, but it inherits the need for empirical validation, false-positive analysis, and version-specific Android modeling.", "These studies define how NativeSpecter should be evaluated rather than supplying a direct algorithm."),
    ]
    for start in range(0, len(comparisons), 3):
        fig = page(pdf, "Paper-by-paper comparison", "NativeSpecter compared with relevant Android, native-code, JNI, and taint-analysis research")
        y = .875
        for name, paper, ns, relation in comparisons[start:start + 3]:
            fig.text(.07, y, name, fontsize=12, weight="bold", color=BLUE)
            y -= .027
            for label, body in (("Paper procedure", paper), ("NativeSpecter difference", ns), ("Relationship", relation)):
                fig.text(.08, y, label + ":", fontsize=8.8, weight="bold", color=GRAY)
                y -= .019
                for line in textwrap.wrap(body, 104):
                    fig.text(.095, y, line, fontsize=8.5, color="#1F2933")
                    y -= .017
                y -= .004
            y -= .018
        pdf.savefig(fig, bbox_inches="tight")
        plt.close(fig)


def text_pages(pdf):
    text_page(pdf, "1. Abstract and scope", [
        ("Abstract", "NativeSpecter is a defensive static-analysis tool for Android APKs and native ELF libraries. It extracts Java/Dex and native call information, matches APIs against a broad source/sink inventory, merges Java and native graph fragments, and reports candidate routes from sensitive sources to potentially consequential sinks. The procedure is designed to expose behavior hidden in native libraries, JNI transitions, Binder/HAL interfaces, and Bionic/Linux operations."),
        ("Scope of this document", "This document describes the process currently implemented in the repository, the problem it addresses, the literature that shaped its design, the algorithms used to produce reports, and the limits of the result. It does not claim that the tool replaces a sound taint analyzer, malware sandbox, or human reverse engineering."),
        ("Terminology", "A source is an API or operation that may introduce sensitive or security-relevant state. A sink is an API or operation that may transmit, persist, modify, execute, or otherwise consume that state. A candidate path is a call-graph route; it is not proof of maliciousness or byte-level information flow."),
    ])
    text_page(pdf, "2. Problem statement and goals", [
        ("Problem", "Android analysis is fragmented across DEX/Java code, JNI glue, native C/C++ libraries, platform services, and system interfaces. A Java-only analyzer can miss behavior implemented in .so files. A native-only analyzer can miss the Java caller, lifecycle context, permissions, and data origin. Generic native calls such as read, write, ioctl, mmap, connect, and crypto operations are also difficult to interpret without a behavioral taxonomy."),
        ("Goals", "The repository aims to provide one practical inspection workflow that: (1) covers both Java and native artifacts; (2) recognizes cross-language symbol spellings; (3) uses a consistent source/sink schema; (4) makes JNI, Binder, Bionic/Linux, SQLite, networking, crypto, and HAL transitions visible; (5) emits explainable candidate paths; and (6) preserves limitations in the report rather than presenting reachability as proof."),
        ("What it mitigates", "The process mitigates blind spots caused by native libraries, JNI boundaries, ELF aliases, versioned symbols, missing API taxonomies, and disconnected Java/native graphs. It helps analysts prioritize suspicious routes and compare malware families, but it does not eradicate malware from a device and does not establish exploitability or actual data transfer."),
    ])
    text_page(pdf, "3. Inputs, transformations, and outputs", [
        ("Inputs", "For an APK, the tool consumes the package, DEX files, manifest, and extracted native libraries. For a standalone ELF, it consumes the binary and its imports, exports, symbols, and recovered native graph. The inventory is stored in nativespecter/data/sources.json and sinks.json."),
        ("Transformations", "DEX analysis produces Java functions, edges, method evidence, permissions, and components. ELF inspection and the default lightweight Radare2 backend recover binary metadata, symbols, functions, and edges without requiring Ghidra. Native names are prefixed with ABI/library context before being merged with Java nodes."),
        ("Outputs", "The analyzer writes analysis.json, source_sink.json, suspicious source-to-sink reports, compact reports, graph JSON/DOT/HTML artifacts, labels, and statistics. The separate training pipeline caches APK fingerprints, skips failed/timeout/zero-path samples, trains a graph/path classifier, and records validation/test metrics. Permissions are retained as analysis evidence but are not currently model features."),
        ("Reproducibility", "Inventory records are explicit JSON objects with API aliases and metadata. The matcher can be probed independently. The repository’s reports preserve the backend used and list limitations such as stripped symbols, indirect calls, and the absence of proven byte-level taint flow."),
    ])
    text_page(pdf, "4. Source/sink taxonomy", [
        ("Java and JNI", "Java records cover framework APIs, files, content providers, settings, accounts, media, sensors, networking, lifecycle, persistence, and control operations. JNI records cover GetStringUTFChars, array and field access, Call*Method, JNI_OnLoad, RegisterNatives, callbacks, and both directions across the boundary."),
        ("Native and platform layers", "Native records cover Bionic/libc/Linux operations, procfs/sysfs, process and memory operations, SQLite, OpenSSL/BoringSSL, sockets, cURL, and file operations. HAL/Binder records represent storage, window, activity, input, account, power, device-policy, notification, and system-service interactions."),
        ("Malware-family organization", "The inventory is organized into behavior families such as information stealing, credential theft, persistence, remote control, ransomware, wiping, interception, fraud, and resource disruption. This is a defensive classification layer: matching a record does not mean the application is malicious."),
        ("Why broad coverage matters", "Source/sink lists are often manually maintained and can become stale as platform APIs and malware implementations evolve. The repository therefore combines named Android APIs with lower-level aliases and native conventions, while retaining category and confidence fields for later refinement."),
    ])
    text_page(pdf, "5. Comparison with prior approaches", [
        ("Classical Android taint analysis", "FlowDroid, Amandroid, IccTA, and DroidSafe emphasize Java/Dalvik semantics, lifecycle modeling, points-to/data-flow precision, framework modeling, and inter-component communication. NativeSpecter borrows the source/sink and cross-component framing, but currently uses a lighter candidate graph instead of a full taint solver."),
        ("Source/sink discovery", "SuSi demonstrates why source/sink lists can be generated and categorized rather than maintained only as ad-hoc lists. NativeSpecter uses an explicit, reviewable inventory because its scope includes malware behaviors, native symbols, JNI, Bionic/Linux, and HAL operations that are outside a conventional Android API-only list."),
        ("Native and inter-language analysis", "JN-SAF and JuCify directly address the Java/native gap. JN-SAF computes inter-language points-to/data-flow information with JNI/NDK modeling and summary-based analysis. JuCify recovers cross-language invocations, merges native and bytecode call graphs, and creates a Jimple-compatible unified model. NativeSpecter adopts the boundary visibility and graph-unification direction, not those full algorithms."),
        ("Native malware and measurement", "Going Native motivates treating native components as security-relevant and measuring their system interactions. DroidNative motivates analyzing malware embedded in native code. NativeSpecter complements those directions with an explainable source/sink catalog and mixed graph paths."),
        ("Evaluation literature", "TaintBench and controlled tool-comparison studies show that benchmark choice, configuration, reflection, ICC, framework modeling, and tool maintenance materially affect results. NativeSpecter now provides reproducible train/validation/test splits, class-weighted graph/path training, validation threshold selection, early stopping, resumable continual learning, and precision/recall/F1-style reports, but these metrics must still be measured on a reviewed benchmark."),
    ])
    text_page(pdf, "6. What the process solves—and what it does not", [
        ("Problems addressed", "The workflow exposes native libraries that Java-only scans may overlook; makes JNI transfers searchable; connects Java callers to native functions and back; highlights low-level data collection and output; provides consistent families for defensive triage; and produces machine-readable evidence for review and downstream tooling."),
        ("Problems not solved", "It does not recover every indirect call, reflection target, virtual dispatch target, function pointer, dynamically loaded library, stripped symbol, obfuscated string, or JNI registration relationship. It does not execute the app, observe runtime-only branches, reconstruct all native semantics, or prove that a particular source value reaches a sink."),
        ("Meaning of eradication", "In this document, ‘eradicates’ means reducing analysis blind spots and removing disconnected Java/native assumptions from the inspection workflow. It does not mean removing malware, deleting payloads, or guaranteeing that an app is safe."),
        ("Recommended analyst use", "Use candidate paths as triage leads. Confirm the path with decompilation, call-site arguments, permissions, lifecycle context, dynamic execution, network evidence, and manual review. A high-confidence inventory match still requires contextual validation."),
    ])
    text_page(pdf, "7. Roadmap to research-level parity", [
        ("Boundary recovery", "Add explicit JNI registration resolution, native-to-Java callback recovery, Java method lookup resolution, dynamic library load tracking, and native Activity/component modeling."),
        ("Unified representation", "Introduce an intermediate representation for native operations or generate Jimple-compatible summaries for native functions, following the unification direction of JuCify."),
        ("Taint and points-to", "Add context-sensitive points-to facts, field/array/object tracking, parameter/return summaries, and inter-language taint propagation, following the analysis direction of JN-SAF, Amandroid, and FlowDroid."),
        ("Evaluation", "Create a labeled benchmark containing Java-only, native-only, Java-to-native, native-to-Java, Binder/HAL, dynamic-loading, and obfuscated cases. Report precision, recall, path coverage, runtime, memory, and false-positive causes."),
        ("Operational safety", "Keep the current candidate-path warning, provenance fields, and evidence artifacts even after adding stronger analysis. Stronger automation should increase explainability rather than hide uncertainty."),
    ])


def references_page(pdf):
    fig = page(pdf, "References", "Selected foundational and directly relevant publications")
    refs = [
        "[1] Arzt et al. FlowDroid: Precise, Context, Flow, Field, Object-Sensitive and Lifecycle-Aware Taint Analysis for Android Apps. PLDI/SIGPLAN 2014. DOI: 10.1145/2594291.2594299.",
        "[2] Wei et al. Amandroid: A Precise and General Inter-component Data Flow Analysis Framework for Security Vetting of Android Apps. TOPS 2018. DOI: 10.1145/3183575.",
        "[3] Li et al. IccTA: Detecting Inter-Component Privacy Leaks in Android Apps. ICSE 2015. DOI: 10.1109/ICSE.2015.48.",
        "[4] Gordon et al. Information-Flow Analysis of Android Applications in DroidSafe. NDSS 2015. DOI: 10.14722/ndss.2015.23089.",
        "[5] Rasthofer, Arzt, Bodden. A Machine-learning Approach for Classifying and Categorizing Android Sources and Sinks (SuSi). NDSS 2014.",
        "[6] Wei et al. JN-SAF: Precise and Efficient NDK/JNI-aware Inter-language Static Analysis Framework for Security Vetting of Android Applications with Native Code. CCS 2018. DOI: 10.1145/3243734.3243835.",
        "[7] Samhi et al. JuCify: A Step Towards Android Code Unification for Enhanced Static Analysis. ICSE 2022. DOI: 10.1145/3510003.3512766.",
        "[8] Afonso et al. Going Native: Using a Large-Scale Analysis of Android Apps to Create a Practical Native-Code Sandboxing Policy. NDSS 2016.",
        "[9] Alam et al. DroidNative: Automating and Optimizing Detection of Android Native Code Malware Variants. Computers & Security 2017. DOI: 10.1016/j.cose.2016.11.011.",
        "[10] Gordon et al. TaintBench: Automatic Real-World Malware Benchmarking of Android Taint Analyses. Empirical Software Engineering 2021. DOI: 10.1007/s10664-021-10013-5.",
        "[11] Zhang et al. Analyzing Android Taint Analysis Tools: FlowDroid, Amandroid, and DroidSafe. IEEE TSE 2021.",
        "[12] Samhi et al. RAICC: Revealing Atypical Inter-Component Communication in Android Apps. ICSE 2021. DOI: 10.1109/ICSE43902.2021.00126.",
        "[13] Sun and Tan. NativeGuard: Protecting Android Applications from Third-Party Native Libraries. WiSec 2014. DOI: 10.1145/2627393.2627396.",
    ]
    y=.875
    for ref in refs:
        lines=textwrap.wrap(ref, 105)
        for line in lines:
            fig.text(.075,y,line,fontsize=8.6,va="top"); y-=.020
        y-=.012
    fig.text(.075,.10,"Repository sources consulted: nativespecter/analyzer.py, graph.py, inventory.py, dex.py, elf.py, radare2.py, ml.py, and data/sources.json plus data/sinks.json.",fontsize=8.2,color=GRAY)
    pdf.savefig(fig,bbox_inches="tight")
    plt.close(fig)


def main():
    with PdfPages(OUT) as pdf:
        fig = plt.figure(figsize=(8.5, 11), facecolor="white")
        fig.text(.08,.84,"NativeSpecter",fontsize=30,weight="bold",color=BLUE)
        fig.text(.08,.785,"Procedure, algorithms, literature position, and limitations",fontsize=16,color=GRAY)
        fig.text(.08,.68,"A journal-style technical process paper for the current repository",fontsize=11)
        fig.text(.08,.57,"Prepared: December 2026",fontsize=10,color=GRAY)
        fig.text(.08,.43,"Abstract",fontsize=13,weight="bold",color=BLUE)
        abstract=("NativeSpecter analyzes Android Java/Dex code and native ELF libraries as a connected "
                  "candidate call graph. It combines DEX extraction, ELF inspection, lightweight Radare2/native "
                  "recovery, source/sink inventory matching, JNI-aware normalization, bounded source-to-sink "
                  "path search, and an optional graph/path malware classifier. This document explains the "
                  "process, its research foundations, the blind spots it reduces, and the stronger algorithms "
                  "still required for proof-level inter-language taint analysis.")
        fig.text(.08,.395,"\n".join(textwrap.wrap(abstract,95)),fontsize=11,va="top",linespacing=1.5)
        fig.text(.08,.18,"Keywords: Android security; native code; JNI; source and sink; call graph; malware analysis; taint analysis",fontsize=9,color=GRAY)
        pdf.savefig(fig,bbox_inches="tight"); plt.close(fig)
        architecture_page(pdf)
        algorithm_page(pdf)
        comparison_page(pdf)
        paper_comparison_pages(pdf)
        text_pages(pdf)
        references_page(pdf)
    print(OUT)


if __name__ == "__main__":
    main()
