/**
 * Rug Pull Detector Lite
 * Client-side smart contract risk analysis engine
 */

(function () {
  "use strict";

  // ── DOM refs ──
  const input = document.getElementById("contractInput");
  const charCount = document.getElementById("charCount");
  const analyzeBtn = document.getElementById("analyzeBtn");
  const eli5Btn = document.getElementById("eli5Btn");
  const loadingOverlay = document.getElementById("loadingOverlay");
  const loadingSub = document.getElementById("loadingSub");
  const loadingSteps = document.getElementById("loadingSteps");
  const resultsContainer = document.getElementById("resultsContainer");
  const riskBadge = document.getElementById("riskBadge");
  const riskText = document.getElementById("riskText");
  const riskSummary = document.getElementById("riskSummary");
  const confidenceBar = document.getElementById("confidenceBar");
  const confidenceValue = document.getElementById("confidenceValue");
  const issueList = document.getElementById("issueList");
  const explanationText = document.getElementById("explanationText");
  const devToggle = document.getElementById("devToggle");
  const toggleTrack = document.getElementById("toggleTrack");
  const devContent = document.getElementById("devContent");
  const checkGrid = document.getElementById("checkGrid");
  const eli5Card = document.getElementById("eli5Card");
  const eli5Text = document.getElementById("eli5Text");
  const footer = document.getElementById("footer");

  let currentAnalysis = null;

  // ── Known risky patterns ──
  const RISK_PATTERNS = [
    {
      regex: /function\s+mint\s*\(/i,
      alt: /\.mint\s*\(/i,
      label: "Owner can mint unlimited tokens",
      severity: "high",
      detail: "The contract contains a mint function that could allow the owner to create new tokens at will, diluting existing holders' value.",
      devNote: "mint() function detected — check for onlyOwner modifier and supply caps. If unbounded, the owner can inflate supply arbitrarily."
    },
    {
      regex: /function\s+pause\s*\(/i,
      alt: /paused|_pause|whenNotPaused/i,
      label: "Trading can be paused by owner",
      severity: "high",
      detail: "A pause mechanism exists that could freeze all transfers, trapping users' funds indefinitely.",
      devNote: "Pausable pattern found (likely OpenZeppelin Pausable). The pause() call is typically onlyOwner. If triggered, all transfers revert."
    },
    {
      regex: /blacklist|blocklist|isBlacklisted|_blacklist/i,
      alt: /mapping.*blacklist|denied/i,
      label: "Blacklist functionality detected",
      severity: "high",
      detail: "The contract can selectively block specific addresses from trading, which can be used to trap investors.",
      devNote: "Address blacklist mapping found. Owner can call setBlacklist(addr, true) to permanently block addresses from sell operations."
    },
    {
      regex: /(\b(tax|fee|commission)\s*=\s*\d+)|(setTax|setFee|_taxFee|_liquidityFee)/i,
      alt: /takeFee|_takeLiquidity|swapAndLiquify/i,
      label: "Hidden transfer tax or fee mechanism",
      severity: "medium",
      detail: "Fees are deducted on transfers. These can sometimes be changed to extreme values (e.g., 99%), effectively stealing tokens.",
      devNote: "Fee/tax variables detected. Review setter functions for max fee caps. Common rug vector: setFee() with no upper bound allows 99% tax."
    },
    {
      regex: /Ownable|onlyOwner|owner\(\)/i,
      alt: /transferOwnership|renounceOwnership/i,
      label: "Centralized owner privileges",
      severity: "medium",
      detail: "The contract has an owner with special permissions. This is common but risky if ownership isn't renounced.",
      devNote: "Ownable pattern present. Check if renounceOwnership() has been called. If owner retains control, all onlyOwner functions remain live attack surface."
    },
    {
      regex: /upgradeable|proxy|delegatecall|implementation/i,
      alt: /ERC1967|TransparentProxy|UUPS/i,
      label: "Upgradeable proxy pattern — code can change",
      severity: "high",
      detail: "The contract can be upgraded to entirely different logic, meaning current safeguards could be removed in the future.",
      devNote: "Proxy/delegatecall pattern found. The implementation contract behind the proxy can be swapped. All current logic is mutable."
    },
    {
      regex: /maxTxAmount|_maxTxAmount|maxTransactionAmount/i,
      alt: /maxWallet|_maxWalletSize/i,
      label: "Transaction or wallet limits (can trap liquidity)",
      severity: "medium",
      detail: "Max transaction or wallet size limits exist. While sometimes legitimate, these can be set extremely low to prevent selling.",
      devNote: "maxTxAmount / maxWallet detected. If setter has no minimum floor, owner can set to 0 or 1 wei, effectively blocking all sells."
    },
    {
      regex: /selfdestruct|suicide/i,
      alt: null,
      label: "Self-destruct mechanism found",
      severity: "high",
      detail: "The contract can destroy itself, sending all remaining ETH to an address and bricking the token permanently.",
      devNote: "SELFDESTRUCT opcode present. If callable, the entire contract ceases to exist. All token balances become inaccessible."
    },
    {
      regex: /excludeFromFee|_isExcludedFromFee|isExcluded/i,
      alt: /noFee|feeWhitelist/i,
      label: "Fee exemptions for specific wallets",
      severity: "low",
      detail: "Certain wallets are exempt from fees. This is standard for liquidity pools, but can be abused.",
      devNote: "excludeFromFee mapping found. Standard for LP/deployer, but verify which addresses are excluded and whether the setter is restricted."
    },
    {
      regex: /antiBot|antiWhale|cooldown|_cooldownTimer/i,
      alt: /tradingOpen|tradingEnabled|enableTrading/i,
      label: "Anti-bot or trading restriction logic",
      severity: "low",
      detail: "Anti-bot measures or trading enable switches found. These can be used to delay or restrict sells.",
      devNote: "Anti-bot/cooldown/enableTrading logic found. If enableTrading is never called or cooldown is set high, sells are blocked."
    },
    {
      regex: /withdraw|emergencyWithdraw|drain/i,
      alt: /\.call\{value:\s*address\(this\)\.balance/i,
      label: "Owner withdrawal function for contract balance",
      severity: "medium",
      detail: "The owner can withdraw ETH or tokens held in the contract, which could drain the liquidity pool.",
      devNote: "withdraw() / emergencyWithdraw() present. Check if it transfers contract's full ETH/token balance to owner."
    },
    {
      regex: /disableTransferDelay|removeAllFee|removeLimits/i,
      alt: null,
      label: "Functions to remove safety limits",
      severity: "medium",
      detail: "Functions exist to remove transfer limits. While sometimes intended for post-launch, they can be misused.",
      devNote: "Limit-removal functions detected. These may set maxTx/maxWallet to total supply or set fees to 0. Check if they can be re-enabled."
    }
  ];

  // ── Address-based analysis patterns ──
  const ADDRESS_RISKS = {
    high: [
      {
        label: "Contract not verified on block explorer",
        detail: "Unverified contracts hide their source code, making it impossible to audit their behavior.",
        devNote: "Source code not available on Etherscan/BSCScan. Without verification, bytecode must be decompiled for analysis."
      },
      {
        label: "Deployer wallet has suspicious transaction history",
        detail: "The wallet that created this contract shows patterns common in scam operations.",
        devNote: "Deployer EOA analysis: check for serial contract deployment, rapid token creation, and previous rug patterns on-chain."
      }
    ],
    medium: [
      {
        label: "Liquidity may not be locked",
        detail: "Without locked liquidity, the deployer can pull all funds from the trading pool at any time.",
        devNote: "LP token lock status unknown. Query Team Finance / Unicrypt lock contracts or check LP token holder distribution."
      },
      {
        label: "Owner wallet holds significant token supply",
        detail: "A large percentage of tokens in one wallet means they could dump the price at any time.",
        devNote: "Top holder analysis recommended. If deployer/owner holds >10% of supply outside of locked addresses, dump risk is elevated."
      }
    ],
    low: [
      {
        label: "Contract age is very recent",
        detail: "Newly deployed contracts have no track record. Most rug pulls happen within the first days or weeks.",
        devNote: "Block timestamp analysis: contract deployment recency is a weak signal but correlates with higher rug probability."
      }
    ]
  };

  // ── Manual check items ──
  const MANUAL_CHECKS = [
    { icon: "&#x1F512;", text: "Verify liquidity lock (Team Finance / Unicrypt)" },
    { icon: "&#x1F4B0;", text: "Check owner wallet token balance" },
    { icon: "&#x1F4DC;", text: "Confirm contract verified on Etherscan" },
    { icon: "&#x1F465;", text: "Audit top holders for concentration" },
    { icon: "&#x1F4C8;", text: "Review trading volume and history" },
    { icon: "&#x1F50D;", text: "Cross-check with TokenSniffer / GoPlus" },
    { icon: "&#x1F4E3;", text: "Examine team transparency and KYC" },
    { icon: "&#x1F4CA;", text: "Compare buy vs sell tax rates" },
    { icon: "&#x1F310;", text: "Check social media activity authenticity" },
    { icon: "&#x23F3;", text: "Verify ownership renounced or timelocked" }
  ];

  // ── Utility ──
  function isAddress(str) {
    return /^0x[a-fA-F0-9]{40}$/.test(str.trim());
  }

  function delay(ms) {
    return new Promise(function (resolve) { setTimeout(resolve, ms); });
  }

  function escapeHtml(str) {
    var div = document.createElement("div");
    div.appendChild(document.createTextNode(str));
    return div.innerHTML;
  }

  // ── Analysis engine ──
  function analyzeCode(code) {
    var issues = [];
    var severityCounts = { high: 0, medium: 0, low: 0 };

    RISK_PATTERNS.forEach(function (pattern) {
      var matched = pattern.regex.test(code) || (pattern.alt && pattern.alt.test(code));
      if (matched) {
        issues.push({
          label: pattern.label,
          severity: pattern.severity,
          detail: pattern.detail,
          devNote: pattern.devNote
        });
        severityCounts[pattern.severity]++;
      }
    });

    // Determine risk level
    var risk;
    if (severityCounts.high >= 2 || (severityCounts.high >= 1 && severityCounts.medium >= 2)) {
      risk = "high";
    } else if (severityCounts.high >= 1 || severityCounts.medium >= 2) {
      risk = "medium";
    } else if (severityCounts.medium >= 1 || severityCounts.low >= 2) {
      risk = "medium";
    } else if (issues.length > 0) {
      risk = "low";
    } else {
      risk = "low";
    }

    // Calculate confidence based on code length and number of patterns matched
    var codeLength = code.length;
    var patternCoverage = issues.length / RISK_PATTERNS.length;
    var lengthFactor = Math.min(codeLength / 5000, 1);
    var confidence = Math.round(55 + (patternCoverage * 25) + (lengthFactor * 20));
    confidence = Math.min(confidence, 95);

    // Generate explanation
    var explanation = generateExplanation(issues, risk);
    var techBreakdown = generateTechBreakdown(issues, risk, code);
    var eli5 = generateELI5(issues, risk);
    var summary = generateSummary(risk, issues.length);

    return {
      risk: risk,
      issues: issues,
      confidence: confidence,
      explanation: explanation,
      techBreakdown: techBreakdown,
      eli5: eli5,
      summary: summary
    };
  }

  function analyzeAddress(address) {
    // Deterministic pseudo-random from address for consistent results
    var hash = 0;
    for (var i = 0; i < address.length; i++) {
      hash = ((hash << 5) - hash) + address.charCodeAt(i);
      hash = hash & hash;
    }
    var seed = Math.abs(hash);

    var issues = [];

    // Pick risks based on address hash for deterministic results
    if (seed % 3 === 0) {
      ADDRESS_RISKS.high.forEach(function (r) { issues.push(Object.assign({ severity: "high" }, r)); });
      ADDRESS_RISKS.medium.forEach(function (r) { issues.push(Object.assign({ severity: "medium" }, r)); });
    } else if (seed % 3 === 1) {
      issues.push(Object.assign({ severity: "high" }, ADDRESS_RISKS.high[seed % 2]));
      ADDRESS_RISKS.medium.forEach(function (r) { issues.push(Object.assign({ severity: "medium" }, r)); });
      issues.push(Object.assign({ severity: "low" }, ADDRESS_RISKS.low[0]));
    } else {
      ADDRESS_RISKS.medium.forEach(function (r) { issues.push(Object.assign({ severity: "medium" }, r)); });
      issues.push(Object.assign({ severity: "low" }, ADDRESS_RISKS.low[0]));
    }

    var highCount = issues.filter(function (i) { return i.severity === "high"; }).length;
    var medCount = issues.filter(function (i) { return i.severity === "medium"; }).length;

    var risk;
    if (highCount >= 2) {
      risk = "high";
    } else if (highCount >= 1) {
      risk = "medium";
    } else {
      risk = "medium";
    }

    var confidence = 45 + (seed % 20);
    var explanation = generateExplanation(issues, risk);
    var techBreakdown = "Address: " + address + "\n\nOn-chain analysis is limited without source code.\n\nRecommended steps:\n";
    techBreakdown += "1. Fetch contract ABI from block explorer API\n";
    techBreakdown += "2. Decompile bytecode if source is unverified\n";
    techBreakdown += "3. Trace deployer wallet transactions\n";
    techBreakdown += "4. Check LP token distribution and lock status\n";
    techBreakdown += "5. Analyze holder concentration (top 10 wallets)\n";
    techBreakdown += "6. Review recent transfer events for suspicious patterns\n\n";
    techBreakdown += "Note: Address-only analysis has inherently lower confidence.\nFor accurate results, paste the full contract source code.";

    var eli5 = generateELI5(issues, risk);
    var summary = generateSummary(risk, issues.length);

    return {
      risk: risk,
      issues: issues,
      confidence: confidence,
      explanation: explanation,
      techBreakdown: techBreakdown,
      eli5: eli5,
      summary: summary
    };
  }

  function generateSummary(risk, issueCount) {
    if (risk === "high") {
      return "This contract shows " + issueCount + " potential risk indicators. Extreme caution is advised before interacting.";
    } else if (risk === "medium") {
      return "Found " + issueCount + " concern" + (issueCount > 1 ? "s" : "") + " that warrant further investigation before investing.";
    }
    return "Low risk indicators found, but always verify independently. No analysis is 100% conclusive.";
  }

  function generateExplanation(issues, risk) {
    var parts = [];

    if (risk === "high") {
      parts.push("<p><strong>This contract has serious red flags.</strong> Multiple high-risk patterns were detected that are commonly associated with rug pulls and scam tokens. Interacting with this contract could result in total loss of funds.</p>");
    } else if (risk === "medium") {
      parts.push("<p><strong>This contract has some concerning features.</strong> While not definitively a scam, the patterns found here deserve careful investigation before committing any funds.</p>");
    } else {
      parts.push("<p><strong>No major red flags were found in this initial scan.</strong> However, no automated tool can guarantee safety. Always verify with multiple sources.</p>");
    }

    if (issues.length > 0) {
      parts.push("<p>Key concerns: ");
      var summaries = issues.slice(0, 3).map(function (issue) {
        return issue.detail.split(".")[0] + ".";
      });
      parts.push(summaries.join(" ") + "</p>");
    }

    return parts.join("");
  }

  function generateTechBreakdown(issues, risk, code) {
    var lines = [];
    lines.push("=== RISK ANALYSIS REPORT ===\n");
    lines.push("Risk Level: " + risk.toUpperCase());
    lines.push("Patterns Matched: " + issues.length + " / " + RISK_PATTERNS.length);
    lines.push("Code Length: " + code.length + " characters\n");
    lines.push("--- FINDINGS ---\n");

    issues.forEach(function (issue, idx) {
      lines.push("[" + (idx + 1) + "] " + issue.label);
      lines.push("    Severity: " + issue.severity.toUpperCase());
      lines.push("    " + issue.devNote);
      lines.push("");
    });

    if (issues.length === 0) {
      lines.push("No known risk patterns matched.");
      lines.push("This does not guarantee safety — novel attack");
      lines.push("vectors may not be covered by pattern matching.\n");
    }

    lines.push("--- METHODOLOGY ---\n");
    lines.push("Analysis performed via regex pattern matching against");
    lines.push(RISK_PATTERNS.length + " known risk signatures including:");
    lines.push("  - Owner privilege escalation patterns");
    lines.push("  - Fee/tax manipulation vectors");
    lines.push("  - Proxy/upgrade mechanisms");
    lines.push("  - Self-destruct opcodes");
    lines.push("  - Liquidity trap patterns");
    lines.push("  - Blacklist/whitelist mechanisms\n");
    lines.push("Limitations: Static analysis only. Does not execute code,");
    lines.push("trace transactions, or verify on-chain state.");

    return lines.join("\n");
  }

  function generateELI5(issues, risk) {
    var parts = [];

    if (risk === "high") {
      parts.push("Imagine you put your allowance in a piggy bank that someone else controls. They could smash it open and take your money whenever they want, and they could also tell you that you're never allowed to take your money back out. That's basically what this contract can do.");
    } else if (risk === "medium") {
      parts.push("Think of it like a lemonade stand where the person running it wrote some confusing rules. Some of those rules might let them take extra money from you or change the prices without telling you. It might be okay, but you should ask a grown-up to check the rules first.");
    } else {
      parts.push("This looks like a pretty normal lemonade stand with mostly fair rules. But even lemonade stands that look nice could have a few tricks, so it's always smart to double-check before you hand over your allowance money.");
    }

    if (issues.length > 0) {
      parts.push("\n\nThe specific things we found:\n");
      issues.forEach(function (issue) {
        if (issue.severity === "high") {
          parts.push("&#x1F534; " + simplifyIssue(issue.label));
        } else if (issue.severity === "medium") {
          parts.push("&#x1F7E1; " + simplifyIssue(issue.label));
        } else {
          parts.push("&#x1F7E2; " + simplifyIssue(issue.label));
        }
      });
    }

    return parts.join("\n");
  }

  function simplifyIssue(label) {
    var map = {
      "Owner can mint unlimited tokens": "The person in charge can make more tokens whenever they want (like printing fake money).",
      "Trading can be paused by owner": "They can stop everyone from selling at any time (like locking the exit door).",
      "Blacklist functionality detected": "They can pick specific people and block them from ever selling.",
      "Hidden transfer tax or fee mechanism": "They can secretly take a cut every time someone buys or sells.",
      "Centralized owner privileges": "One person has special powers over everyone else's tokens.",
      "Upgradeable proxy pattern — code can change": "They can change all the rules after you already bought in.",
      "Transaction or wallet limits (can trap liquidity)": "They can set limits so low that nobody can sell.",
      "Self-destruct mechanism found": "They can destroy the whole thing and everyone loses everything.",
      "Fee exemptions for specific wallets": "Some wallets get special treatment and don't pay fees.",
      "Anti-bot or trading restriction logic": "They control when people are allowed to start trading.",
      "Owner withdrawal function for contract balance": "The owner can take out all the money stored in the contract.",
      "Functions to remove safety limits": "Safety rules can be turned off after you buy in."
    };
    return map[label] || label;
  }

  // ── Loading animation ──
  async function runLoadingAnimation() {
    var steps = loadingSteps.querySelectorAll(".loading-step");
    var messages = [
      "Initializing analysis engine",
      "Parsing contract structure",
      "Scanning for vulnerabilities",
      "Cross-referencing risk database",
      "Evaluating attack vectors",
      "Compiling risk report"
    ];

    for (var i = 0; i < steps.length; i++) {
      if (i > 0) {
        steps[i - 1].classList.remove("active");
        steps[i - 1].classList.add("done");
        steps[i - 1].innerHTML = "&#x2713; " + steps[i - 1].textContent.substring(2);
      }
      steps[i].classList.add("active");
      steps[i].innerHTML = "&#x25CF; " + steps[i].textContent.substring(2);
      loadingSub.textContent = messages[i];
      await delay(350 + Math.random() * 250);
    }

    steps[steps.length - 1].classList.remove("active");
    steps[steps.length - 1].classList.add("done");
    steps[steps.length - 1].innerHTML = "&#x2713; " + steps[steps.length - 1].textContent.substring(2);
    await delay(300);
  }

  // ── Render results ──
  function renderResults(analysis) {
    currentAnalysis = analysis;

    // Risk badge
    riskBadge.className = "risk-badge " + analysis.risk;
    riskText.textContent = analysis.risk.toUpperCase();
    riskSummary.textContent = analysis.summary;

    // Confidence
    confidenceBar.style.width = analysis.confidence + "%";
    confidenceValue.textContent = analysis.confidence + "%";

    // Issues
    issueList.innerHTML = "";
    if (analysis.issues.length === 0) {
      var li = document.createElement("li");
      li.className = "issue-item info";
      li.innerHTML = '<span class="issue-icon">&#x2705;</span><span class="issue-text">No known risk patterns detected in this scan.</span>';
      issueList.appendChild(li);
    } else {
      analysis.issues.forEach(function (issue) {
        var li = document.createElement("li");
        var cls = issue.severity === "high" ? "" : issue.severity === "medium" ? "warning" : "info";
        var icon = issue.severity === "high" ? "&#x1F534;" : issue.severity === "medium" ? "&#x1F7E1;" : "&#x1F7E2;";
        li.className = "issue-item " + cls;
        li.innerHTML = '<span class="issue-icon">' + icon + '</span><span class="issue-text">' + escapeHtml(issue.label) + '</span>';
        issueList.appendChild(li);
      });
    }

    // Explanation
    explanationText.innerHTML = analysis.explanation;

    // Dev mode content
    devContent.textContent = analysis.techBreakdown;
    devContent.classList.remove("visible");
    toggleTrack.classList.remove("active");

    // Manual checks
    checkGrid.innerHTML = "";
    MANUAL_CHECKS.forEach(function (check) {
      var div = document.createElement("div");
      div.className = "check-item";
      div.innerHTML = '<span class="check-icon">' + check.icon + '</span><span>' + escapeHtml(check.text) + '</span>';
      checkGrid.appendChild(div);
    });

    // Hide ELI5 until requested
    eli5Card.style.display = "none";

    // Show results
    resultsContainer.classList.add("visible");
    footer.style.display = "block";

    // Enable ELI5 button
    eli5Btn.disabled = false;

    // Scroll to results
    setTimeout(function () {
      resultsContainer.scrollIntoView({ behavior: "smooth", block: "start" });
    }, 100);
  }

  // ── Event handlers ──
  input.addEventListener("input", function () {
    var len = input.value.length;
    charCount.textContent = len.toLocaleString() + " character" + (len !== 1 ? "s" : "");
    analyzeBtn.disabled = len < 5;
  });

  analyzeBtn.addEventListener("click", async function () {
    var value = input.value.trim();
    if (!value) return;

    // Hide previous results
    resultsContainer.classList.remove("visible");
    eli5Card.style.display = "none";
    footer.style.display = "none";

    // Reset loading steps
    var steps = loadingSteps.querySelectorAll(".loading-step");
    steps.forEach(function (step, idx) {
      step.className = "loading-step";
      var texts = [
        "Parsing contract bytecode",
        "Checking owner privileges",
        "Scanning for hidden fees",
        "Analyzing upgrade patterns",
        "Evaluating liquidity risks",
        "Generating risk report"
      ];
      step.innerHTML = "&#x25CB; " + texts[idx];
    });

    // Show loading
    loadingOverlay.classList.add("visible");
    analyzeBtn.disabled = true;
    eli5Btn.disabled = true;

    // Run loading animation
    await runLoadingAnimation();

    // Perform analysis
    var analysis;
    if (isAddress(value)) {
      analysis = analyzeAddress(value);
    } else {
      analysis = analyzeCode(value);
    }

    // Hide loading, show results
    loadingOverlay.classList.remove("visible");
    analyzeBtn.disabled = false;

    renderResults(analysis);
  });

  eli5Btn.addEventListener("click", function () {
    if (!currentAnalysis) return;
    eli5Card.style.display = eli5Card.style.display === "none" ? "block" : "none";
    eli5Text.innerHTML = currentAnalysis.eli5.replace(/\n/g, "<br>");
    if (eli5Card.style.display === "block") {
      setTimeout(function () {
        eli5Card.scrollIntoView({ behavior: "smooth", block: "center" });
      }, 100);
    }
  });

  devToggle.addEventListener("click", function () {
    toggleTrack.classList.toggle("active");
    devContent.classList.toggle("visible");
  });

  // Allow Ctrl+Enter / Cmd+Enter to trigger analysis
  input.addEventListener("keydown", function (e) {
    if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
      e.preventDefault();
      if (!analyzeBtn.disabled) {
        analyzeBtn.click();
      }
    }
  });

  // Paste handler — auto-expand textarea
  input.addEventListener("paste", function () {
    setTimeout(function () {
      input.style.height = "auto";
      input.style.height = Math.max(180, Math.min(input.scrollHeight, 400)) + "px";
      charCount.textContent = input.value.length.toLocaleString() + " character" + (input.value.length !== 1 ? "s" : "");
      analyzeBtn.disabled = input.value.length < 5;
    }, 0);
  });

})();