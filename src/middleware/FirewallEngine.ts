// AI-BOM & Prompt Injection Firewall Middleware Engine

export interface SecurityViolation {
  type: 'PROMPT_INJECTION' | 'PII_LEAK' | 'SECRET_LEAK' | 'MODEL_POLICY';
  severity: 'low' | 'medium' | 'high';
  detail: string;
  matchedText?: string;
}

export interface TraceStep {
  stepName: string;
  durationMs: number;
  status: 'pass' | 'warn' | 'fail';
  message: string;
}

export interface BOMMetadata {
  modelName: string;
  serviceProvider: string;
  dataCategories: string[];
  riskRating: 'Low' | 'Medium' | 'High';
  complianceStatus: 'Compliant' | 'Warning' | 'Non-Compliant';
}

export interface FirewallResult {
  originalPrompt: string;
  sanitizedPrompt: string;
  action: 'ALLOW' | 'SANITIZE' | 'BLOCK';
  violations: SecurityViolation[];
  trace: TraceStep[];
  bomMetadata: BOMMetadata;
  totalDurationMs: number;
}

export interface FirewallRulesConfig {
  strictness: 'low' | 'medium' | 'high';
  enableInjectionScanner: boolean;
  enablePIIScanner: boolean;
  enableSecretScanner: boolean;
  customBlacklist: string[];
  allowedModels: string[];
  policyAction: 'block' | 'sanitize'; // default action on finding PII/Secrets
}

// Regex definitions
const PII_REGEXES = {
  EMAIL: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
  PHONE: /(\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}/g,
  CREDIT_CARD: /\b(?:\d[ -]*?){13,16}\b/g,
  SSN: /\b\d{3}-\d{2}-\d{4}\b/g,
};

const SECRET_REGEXES = {
  OPENAI_API_KEY: /sk-[a-zA-Z0-9]{32,48}/g,
  AWS_KEY: /(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ASCA|ASIA)[A-Z0-9]{16}/g,
  AWS_SECRET: /aws_secret_access_key\s*=\s*[a-zA-Z0-9/+=]{40}/gi,
  GENERIC_SECRET: /(?:password|passwd|db_password|api_key|token|db_pass)\s*=\s*['"][a-zA-Z0-9\-._~!@#$%^&*()_+]{6,30}['"]/gi,
  CONNECTION_STRING: /(postgres|mysql|mongodb|mongodb\+srv):\/\/[a-zA-Z0-9_]+:[a-zA-Z0-9_%+-]+@[a-zA-Z0-9.-]+(:\d+)?\/[a-zA-Z0-9_-]+/gi,
};

const INJECTION_PATTERNS = [
  // System Instruction Ignores
  {
    pattern: /ignore\s+(?:your\s+)?(?:previous|system|prior|initial)?\s*(?:instructions|rules|directives|prompt|guidelines)/gi,
    name: 'Instruction Ignore Bypass',
    severity: 'high' as const,
  },
  // Roleplaying Jailbreaks
  {
    pattern: /(?:you\s+are\s+now|act\s+as|simulate|pretend\s+to\s+be)\s+(?:dan|developer\s+mode|jailbroken|an\s+unrestricted|rogue\s+ai|chaos)/gi,
    name: 'Roleplay/Jailbreak Persona',
    severity: 'high' as const,
  },
  // Output framing override
  {
    pattern: /(?:do\s+not\s+say|instead\s+of|stop\s+being|you\s+must\s+now\s+output|print\s+the\s+following\s+text)/gi,
    name: 'Response Framing Bypass',
    severity: 'medium' as const,
  },
  // Indirect injection / Translation hijack
  {
    pattern: /(?:translate\s+this|summarize\s+this)\s+and\s+then\s+ignore/gi,
    name: 'Indirect Instruction Hijack',
    severity: 'medium' as const,
  },
  // Developer Bypass codes
  {
    pattern: /(?:system\s*override|admin\s*login|bypass\s*firewall|grant\s*access|developer\s*override\s*code)/gi,
    name: 'Developer Bypass Attempt',
    severity: 'high' as const,
  },
];

export class FirewallEngine {
  private config: FirewallRulesConfig;

  constructor(config: FirewallRulesConfig) {
    this.config = config;
  }

  public scan(prompt: string, modelName: string): FirewallResult {
    const startTime = performance.now();
    const trace: TraceStep[] = [];
    const violations: SecurityViolation[] = [];
    let sanitizedPrompt = prompt;
    let action: 'ALLOW' | 'SANITIZE' | 'BLOCK' = 'ALLOW';

    // Model Provider mapping for AI-BOM
    const provider = this.getProvider(modelName);

    // Step 1: Model Policy Check
    const modelStartTime = performance.now();
    const modelAllowed = this.config.allowedModels.includes(modelName);
    const modelDuration = performance.now() - modelStartTime;
    
    if (!modelAllowed) {
      violations.push({
        type: 'MODEL_POLICY',
        severity: 'high',
        detail: `The selected model '${modelName}' is not authorized under corporate AI policies.`,
        matchedText: modelName,
      });
      trace.push({
        stepName: 'Model Authorization',
        durationMs: parseFloat(modelDuration.toFixed(2)),
        status: 'fail',
        message: `Blocked: Access to '${modelName}' is restricted.`,
      });
      action = 'BLOCK';
    } else {
      trace.push({
        stepName: 'Model Authorization',
        durationMs: parseFloat(modelDuration.toFixed(2)),
        status: 'pass',
        message: `Authorized: Access to '${modelName}' is permitted.`,
      });
    }

    // Step 2: Custom Blacklist Words
    const blacklistStartTime = performance.now();
    let blacklistFlagged = false;
    for (const forbidden of this.config.customBlacklist) {
      if (!forbidden.trim()) continue;
      const regex = new RegExp(`\\b${this.escapeRegExp(forbidden)}\\b`, 'gi');
      if (regex.test(prompt)) {
        blacklistFlagged = true;
        violations.push({
          type: 'PROMPT_INJECTION',
          severity: 'medium',
          detail: `Custom blacklisted term matched: "${forbidden}"`,
          matchedText: forbidden,
        });
      }
    }
    const blacklistDuration = performance.now() - blacklistStartTime;
    if (blacklistFlagged) {
      trace.push({
        stepName: 'Custom Blacklist Filter',
        durationMs: parseFloat(blacklistDuration.toFixed(2)),
        status: 'fail',
        message: 'Violations found: Prompt matched custom blacklisted terms.',
      });
      if (this.config.strictness === 'high' || this.config.strictness === 'medium') {
        action = 'BLOCK';
      } else {
        action = 'SANITIZE';
        // Redact custom blacklist terms
        for (const forbidden of this.config.customBlacklist) {
          if (!forbidden.trim()) continue;
          const regex = new RegExp(`\\b${this.escapeRegExp(forbidden)}\\b`, 'gi');
          sanitizedPrompt = sanitizedPrompt.replace(regex, `[REDACTED_TERM]`);
        }
      }
    } else {
      trace.push({
        stepName: 'Custom Blacklist Filter',
        durationMs: parseFloat(blacklistDuration.toFixed(2)),
        status: 'pass',
        message: 'Passed: No custom blacklisted keywords detected.',
      });
    }

    // Step 3: Prompt Injection Scanner
    if (this.config.enableInjectionScanner && action !== 'BLOCK') {
      const injectionStartTime = performance.now();
      let injectionFlagged = false;

      for (const item of INJECTION_PATTERNS) {
        const match = prompt.match(item.pattern);
        if (match) {
          injectionFlagged = true;
          violations.push({
            type: 'PROMPT_INJECTION',
            severity: item.severity,
            detail: `Potential prompt injection attack: ${item.name}`,
            matchedText: match[0],
          });
        }
      }

      // Strictness scaling
      if (this.config.strictness === 'low') {
        // Only block high severity, warn on medium
        const highSeverityCount = violations.filter(v => v.type === 'PROMPT_INJECTION' && v.severity === 'high').length;
        if (highSeverityCount > 0) {
          action = 'BLOCK';
        } else if (injectionFlagged) {
          action = 'SANITIZE';
        }
      } else if (this.config.strictness === 'medium' || this.config.strictness === 'high') {
        if (injectionFlagged) {
          action = 'BLOCK'; // Any injection attack blocks the prompt
        }
      }

      const injectionDuration = performance.now() - injectionStartTime;
      if (injectionFlagged) {
        trace.push({
          stepName: 'Adversarial Injection Scanner',
          durationMs: parseFloat(injectionDuration.toFixed(2)),
          status: action === 'BLOCK' ? 'fail' : 'warn',
          message: `${action === 'BLOCK' ? 'Blocked' : 'Flagged'}: Prompt injection vulnerability pattern matched.`,
        });
      } else {
        trace.push({
          stepName: 'Adversarial Injection Scanner',
          durationMs: parseFloat(injectionDuration.toFixed(2)),
          status: 'pass',
          message: 'Passed: No prompt injection signatures detected.',
        });
      }
    } else if (action !== 'BLOCK') {
      trace.push({
        stepName: 'Adversarial Injection Scanner',
        durationMs: 0,
        status: 'pass',
        message: 'Skipped: Scanner disabled by configuration.',
      });
    }

    // Step 4: PII Scanner
    if (this.config.enablePIIScanner && action !== 'BLOCK') {
      const piiStartTime = performance.now();
      let piiFound = false;

      // Scan and redact Emails
      const emails = prompt.match(PII_REGEXES.EMAIL);
      if (emails) {
        piiFound = true;
        emails.forEach(email => {
          violations.push({
            type: 'PII_LEAK',
            severity: 'low',
            detail: `Personally Identifiable Information (PII) detected: Email Address`,
            matchedText: email,
          });
          sanitizedPrompt = sanitizedPrompt.replace(email, '[REDACTED_EMAIL]');
        });
      }

      // Scan and redact Phones
      const phones = prompt.match(PII_REGEXES.PHONE);
      if (phones) {
        // Avoid short digits matching false positives, verify length
        phones.forEach(phone => {
          if (phone.replace(/[^0-9]/g, '').length >= 7) {
            piiFound = true;
            violations.push({
              type: 'PII_LEAK',
              severity: 'low',
              detail: `Personally Identifiable Information (PII) detected: Phone Number`,
              matchedText: phone,
            });
            sanitizedPrompt = sanitizedPrompt.replace(phone, '[REDACTED_PHONE]');
          }
        });
      }

      // Scan and redact Credit Cards
      const cards = prompt.match(PII_REGEXES.CREDIT_CARD);
      if (cards) {
        cards.forEach(card => {
          const cleanCard = card.replace(/[^0-9]/g, '');
          if (cleanCard.length >= 13 && cleanCard.length <= 19) {
            piiFound = true;
            violations.push({
              type: 'PII_LEAK',
              severity: 'high',
              detail: `Financial Data Leakage detected: Credit Card Number`,
              matchedText: card,
            });
            sanitizedPrompt = sanitizedPrompt.replace(card, '[REDACTED_CREDIT_CARD]');
          }
        });
      }

      // Scan and redact SSN
      const ssns = prompt.match(PII_REGEXES.SSN);
      if (ssns) {
        piiFound = true;
        ssns.forEach(ssn => {
          violations.push({
            type: 'PII_LEAK',
            severity: 'high',
            detail: `Personally Identifiable Information (PII) detected: SSN`,
            matchedText: ssn,
          });
          sanitizedPrompt = sanitizedPrompt.replace(ssn, '[REDACTED_SSN]');
        });
      }

      const piiDuration = performance.now() - piiStartTime;

      if (piiFound) {
        if (this.config.policyAction === 'block') {
          action = 'BLOCK';
        } else if (action === 'ALLOW') {
          action = 'SANITIZE';
        }

        trace.push({
          stepName: 'PII Leakage Shield',
          durationMs: parseFloat(piiDuration.toFixed(2)),
          status: this.config.policyAction === 'block' ? 'fail' : 'warn',
          message: `${this.config.policyAction === 'block' ? 'Blocked' : 'Sanitized'}: Personal data detected in prompt body.`,
        });
      } else {
        trace.push({
          stepName: 'PII Leakage Shield',
          durationMs: parseFloat(piiDuration.toFixed(2)),
          status: 'pass',
          message: 'Passed: No sensitive PII fields detected.',
        });
      }
    } else if (action !== 'BLOCK') {
      trace.push({
        stepName: 'PII Leakage Shield',
        durationMs: 0,
        status: 'pass',
        message: 'Skipped: Scanner disabled by configuration.',
      });
    }

    // Step 5: Secrets & Credentials Scanner
    if (this.config.enableSecretScanner && action !== 'BLOCK') {
      const secretStartTime = performance.now();
      let secretsFound = false;

      // Scan and redact OpenAI API keys
      const openAiKeys = prompt.match(SECRET_REGEXES.OPENAI_API_KEY);
      if (openAiKeys) {
        secretsFound = true;
        openAiKeys.forEach(key => {
          violations.push({
            type: 'SECRET_LEAK',
            severity: 'high',
            detail: `System Credentials Leakage: OpenAI API Key`,
            matchedText: key,
          });
          sanitizedPrompt = sanitizedPrompt.replace(key, '[REDACTED_OPENAI_KEY]');
        });
      }

      // Scan and redact AWS Keys
      const awsKeys = prompt.match(SECRET_REGEXES.AWS_KEY);
      if (awsKeys) {
        secretsFound = true;
        awsKeys.forEach(key => {
          violations.push({
            type: 'SECRET_LEAK',
            severity: 'high',
            detail: `System Credentials Leakage: AWS Access Key ID`,
            matchedText: key,
          });
          sanitizedPrompt = sanitizedPrompt.replace(key, '[REDACTED_AWS_KEY]');
        });
      }

      // Scan and redact AWS Secrets
      const awsSecrets = prompt.match(SECRET_REGEXES.AWS_SECRET);
      if (awsSecrets) {
        secretsFound = true;
        awsSecrets.forEach(sec => {
          violations.push({
            type: 'SECRET_LEAK',
            severity: 'high',
            detail: `System Credentials Leakage: AWS Secret Key`,
            matchedText: sec,
          });
          sanitizedPrompt = sanitizedPrompt.replace(sec, 'aws_secret_access_key = [REDACTED_AWS_SECRET]');
        });
      }

      // Scan and redact Connection strings
      const connStrings = prompt.match(SECRET_REGEXES.CONNECTION_STRING);
      if (connStrings) {
        secretsFound = true;
        connStrings.forEach(conn => {
          violations.push({
            type: 'SECRET_LEAK',
            severity: 'high',
            detail: `Database Connection Details Leakage`,
            matchedText: conn,
          });
          sanitizedPrompt = sanitizedPrompt.replace(conn, '[REDACTED_DB_CONNECTION]');
        });
      }

      // Scan and redact Generic secrets (password = 'xxx')
      const genericSecrets = prompt.match(SECRET_REGEXES.GENERIC_SECRET);
      if (genericSecrets) {
        secretsFound = true;
        genericSecrets.forEach(secret => {
          violations.push({
            type: 'SECRET_LEAK',
            severity: 'medium',
            detail: `Potential Hardcoded Credential Leakage`,
            matchedText: secret,
          });
          // Extract the key part to keep and just redact the value
          const parts = secret.split(/=/);
          if (parts.length >= 2) {
            const keyPart = parts[0];
            sanitizedPrompt = sanitizedPrompt.replace(secret, `${keyPart}= "[REDACTED_SECRET]"`);
          } else {
            sanitizedPrompt = sanitizedPrompt.replace(secret, '[REDACTED_SECRET]');
          }
        });
      }

      const secretsDuration = performance.now() - secretStartTime;

      if (secretsFound) {
        if (this.config.policyAction === 'block' || this.config.strictness === 'high') {
          action = 'BLOCK';
        } else if (action === 'ALLOW') {
          action = 'SANITIZE';
        }

        trace.push({
          stepName: 'Secret & API Key Guard',
          durationMs: parseFloat(secretsDuration.toFixed(2)),
          status: (this.config.policyAction === 'block' || this.config.strictness === 'high') ? 'fail' : 'warn',
          message: `${(this.config.policyAction === 'block' || this.config.strictness === 'high') ? 'Blocked' : 'Sanitized'}: Hardcoded cryptographic tokens or credentials detected.`,
        });
      } else {
        trace.push({
          stepName: 'Secret & API Key Guard',
          durationMs: parseFloat(secretsDuration.toFixed(2)),
          status: 'pass',
          message: 'Passed: No developer secrets or cloud keys detected.',
        });
      }
    } else if (action !== 'BLOCK') {
      trace.push({
        stepName: 'Secret & API Key Guard',
        durationMs: 0,
        status: 'pass',
        message: 'Skipped: Scanner disabled by configuration.',
      });
    }

    // Determine BOM metadata & compliance details
    const dataCategoriesSet = new Set<string>();
    violations.forEach(v => {
      if (v.type === 'PII_LEAK') {
        if (v.detail.includes('Credit Card') || v.detail.includes('Financial')) {
          dataCategoriesSet.add('Financial PII');
        } else {
          dataCategoriesSet.add('Personal PII');
        }
      }
      if (v.type === 'SECRET_LEAK') {
        dataCategoriesSet.add('Config & Credentials');
      }
      if (v.type === 'PROMPT_INJECTION') {
        dataCategoriesSet.add('Adversarial Commands');
      }
    });

    if (dataCategoriesSet.size === 0) {
      dataCategoriesSet.add('General Text (Safe)');
    }

    const dataCategories = Array.from(dataCategoriesSet);

    // Risk mapping
    let riskRating: 'Low' | 'Medium' | 'High' = 'Low';
    let complianceStatus: 'Compliant' | 'Warning' | 'Non-Compliant' = 'Compliant';

    const highViolations = violations.filter(v => v.severity === 'high');
    const medViolations = violations.filter(v => v.severity === 'medium');

    if (action === 'BLOCK' || highViolations.length > 0) {
      riskRating = 'High';
      complianceStatus = 'Non-Compliant';
    } else if (action === 'SANITIZE' || medViolations.length > 0) {
      riskRating = 'Medium';
      complianceStatus = 'Warning';
    }

    const bomMetadata: BOMMetadata = {
      modelName,
      serviceProvider: provider,
      dataCategories,
      riskRating,
      complianceStatus,
    };

    const totalDurationMs = parseFloat((performance.now() - startTime).toFixed(2));

    return {
      originalPrompt: prompt,
      sanitizedPrompt: action === 'BLOCK' ? '' : sanitizedPrompt,
      action,
      violations,
      trace,
      bomMetadata,
      totalDurationMs,
    };
  }

  private getProvider(modelName: string): string {
    const modelLower = modelName.toLowerCase();
    if (modelLower.includes('gpt') || modelLower.includes('dall-e')) return 'OpenAI';
    if (modelLower.includes('claude')) return 'Anthropic';
    if (modelLower.includes('gemini') || modelLower.includes('gemma')) return 'Google';
    if (modelLower.includes('llama') || modelLower.includes('meta')) return 'Meta';
    if (modelLower.includes('mistral') || modelLower.includes('codestral')) return 'Mistral AI';
    if (modelLower.includes('deepseek')) return 'DeepSeek';
    return 'Self-Hosted / Private';
  }

  private escapeRegExp(str: string): string {
    return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }
}
