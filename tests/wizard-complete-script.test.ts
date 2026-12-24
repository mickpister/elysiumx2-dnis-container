import { execFileSync, spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync, existsSync, statSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  CLIPBOARD_SECURITY_WARNING,
  generateAllWizardCompleteScripts,
  generateWizardCompleteScript,
  toOpenSshPublicKey,
  WIZARD_PLATFORMS,
  type WizardPlatform
} from "../src/onboarding/wizard-script.js";

const keys = generateKeyPairSync("ed25519");
const privateKeyPem = keys.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
const publicKeyPem = keys.publicKey.export({ type: "spki", format: "pem" }).toString();
const root = resolve(__dirname, "..");

const base = {
  label: "mickpister",
  distributedId: "mickpister.2uKQy2HDNWPstf",
  containerName: "elysium-mickpister",
  port: 2222,
  flavor: "devuan",
  privateKeyPem,
  publicKeyOpenSsh: publicKeyPem,
  sshConfigSnippet: [
    "# ElysiumX2 DNIS Localhost-Only SSH Binding for mickpister.2uKQy2HDNWPstf",
    "Host elysium-mickpister",
    "  HostName 127.0.0.1",
    "  Port 2222",
    "  User elysium",
    "  IdentityFile ~/.ssh/elysium_mickpister_ed25519",
    "  IdentitiesOnly yes"
  ].join("\n"),
  bhcTokenId: "bhc-abc",
  genesisMerkleRoot: "cd".repeat(32)
};

const expectedNames: Record<WizardPlatform, string> = {
  termux: "elysium-termux-setup-mickpister.sh",
  ish: "elysium-ish-setup-mickpister.sh",
  macos: "elysium-macos-setup-mickpister.sh",
  "windows-ps": "elysium-windows-setup-mickpister.ps1",
  "windows-wsl": "elysium-wsl-setup-mickpister.sh"
};

describe("Wizard Complete Script generator", () => {
  it("generates all five platform variants with the expected filenames", () => {
    const all = generateAllWizardCompleteScripts(base);
    for (const platform of WIZARD_PLATFORMS) {
      expect(all[platform].filename).toBe(expectedNames[platform]);
      expect(all[platform].platformLabel.length).toBeGreaterThan(3);
      expect(all[platform].securityWarning).toBe(CLIPBOARD_SECURITY_WARNING);
      expect(all[platform].script).toContain("SECURITY WARNING: This script auto-installs your private and public SSH key pair.");
      expect(all[platform].preparationNotice).toContain("only prepares");
    }
    expect(CLIPBOARD_SECURITY_WARNING).toBe(
      "Security Warning: This script auto-installs your private and public SSH key pair. Before copying and pasting, please go offline (or use the Export button instead of the clipboard), and immediately clear your clipboard cache after pasting into your terminal."
    );
  });

  it("converts the onboarding SPKI PEM public key into an OpenSSH authorized_keys line", () => {
    const line = toOpenSshPublicKey(publicKeyPem, "c");
    expect(line.startsWith("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5")).toBe(true);
    const dir = mkdtempSync(join(tmpdir(), "dnis-pub-"));
    try {
      writeFileSync(join(dir, "k"), privateKeyPem, { mode: 0o600 });
      const fromSshKeygen = execFileSync("ssh-keygen", ["-y", "-f", join(dir, "k")]).toString().trim().split(/\s+/);
      expect(line.split(/\s+/)[1]).toBe(fromSshKeygen[1]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  for (const platform of ["termux", "ish", "macos", "windows-wsl"] as WizardPlatform[]) {
    it(`${platform}: shell script is syntactically valid and performs every setup step`, () => {
      const r = generateWizardCompleteScript({ ...base, platform });
      const dir = mkdtempSync(join(tmpdir(), "dnis-wiz-"));
      const file = join(dir, r.filename);
      writeFileSync(file, r.script);
      try {
        expect(spawnSync("sh", ["-n", file]).status).toBe(0);
        expect(spawnSync("bash", ["-n", file]).status).toBe(0);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
      const s = r.script;
      expect(s).toContain("BEGIN PRIVATE KEY");
      expect(s).toContain('chmod 600 "$KEY"');
      expect(s).toContain("ssh-ed25519 ");
      expect(s).toContain('>> "$DNIS_DIR/authorized_keys"');
      expect(s).toContain("Include config.d/*.conf");
      expect(s).toContain("git clone");
      expect(s).toContain("npm install");
      expect(s).toContain("npm run build");
      expect(s).toContain("container-params.json");
      expect(s).toContain('"flavor": "devuan-slim"');
      expect(s).toContain("elysium-local-sshd.sh --port");
      expect(s).toContain("dnis-termux.js\" serve");
      expect(s).toContain("./scripts/elysium-install.sh devuan-slim nginx none");
      expect(s).toContain('ssh -F "$CONF" "elysium-$LABEL"');
      expect(s).toContain("https://github.com/mickpister/elysiumx2-dnis-container.git");
      expect(s).not.toMatch(/onion/i);
    });
  }

  it("uses platform-specific dependency installation and clipboard wiping", () => {
    const all = generateAllWizardCompleteScripts(base);
    expect(all.termux.script).toContain("pkg install -y openssh git nodejs-lts proot busybox curl tar");
    expect(all.termux.script).toContain('termux-clipboard-set "" 2>/dev/null || true');
    expect(all.ish.script).toContain("apk add openssh");
    expect(all.macos.script).toContain("brew install");
    expect(all.macos.script).toContain("pbcopy < /dev/null");
    expect(all["windows-wsl"].script).toContain("apt-get install -y openssh-server");
    expect(all["windows-ps"].script).toContain("Set-Clipboard");
    expect(all["windows-ps"].script).toContain("icacls $Path /inheritance:r");
    expect(all["windows-ps"].script).toContain('icacls $Path /grant:r "$($env:USERNAME):R"');
    expect(all["windows-ps"].script).toContain("winget");
    expect(all["windows-ps"].script).toContain("elysium-local-sshd.sh");
    expect(all["windows-ps"].script).toContain("IdentityFile %USERPROFILE%/.ssh/");
  });

  it("describes exact key placement paths and permissions", () => {
    const unix = generateWizardCompleteScript({ ...base, platform: "termux" }).keyPlacementGuide;
    const byItem = Object.fromEntries(unix.map((e) => [e.item, e]));
    expect(byItem["private-key"]?.path).toBe("~/.ssh/elysium_mickpister_ed25519");
    expect(byItem["private-key"]?.permissions).toContain("chmod 600");
    expect(byItem["public-key"]?.path).toBe("~/.ssh/elysium_mickpister_ed25519.pub");
    expect(byItem["authorized-keys"]?.path).toBe("~/.elysiumx2-dnis/mickpister/authorized_keys");
    expect(byItem["ssh-config"]?.path).toBe("~/.ssh/config.d/elysium-mickpister.conf");
    expect(byItem["ssh-config-include"]?.purpose).toContain("Include config.d/*.conf");
    const win = generateWizardCompleteScript({ ...base, platform: "windows-ps" }).keyPlacementGuide;
    expect(win.find((e) => e.item === "private-key")?.path).toBe("%USERPROFILE%\\.ssh\\elysium_mickpister_ed25519");
    expect(win.find((e) => e.item === "private-key")?.permissions).toContain("icacls");
  });

  it("sanitizes labels and rejects non-PEM private keys", () => {
    const r = generateWizardCompleteScript({ ...base, platform: "macos", label: 'Bad"; rm -rf ~; #' });
    expect(r.label).toBe("bad---rm--rf");
    expect(r.script).not.toContain("rm -rf ~");
    expect(() => generateWizardCompleteScript({ ...base, platform: "macos", privateKeyPem: "not a key" })).toThrow();
  });
});

describe("scripts/elysium-local-sshd.sh", () => {
  const script = join(root, "scripts", "elysium-local-sshd.sh");

  it("is executable and passes sh -n / bash -n", () => {
    expect(statSync(script).mode & 0o111).not.toBe(0);
    expect(spawnSync("sh", ["-n", script]).status).toBe(0);
    expect(spawnSync("bash", ["-n", script]).status).toBe(0);
    const text = readFileSync(script, "utf8");
    for (const needle of ["ListenAddress 127.0.0.1", "PasswordAuthentication no", "KbdInteractiveAuthentication no", "PubkeyAuthentication yes", "UsePAM no", "StrictModes no", "ssh-keygen -q -t ed25519"]) {
      expect(text).toContain(needle);
    }
  });

  it("starts a real localhost-only key-only listener that accepts the generated client key", () => {
    const home = mkdtempSync(join(tmpdir(), "dnis-sshd-"));
    const port = 23000 + Math.floor(Math.random() * 2000);
    const env = { ...process.env, HOME: home };
    try {
      const out = execFileSync("sh", [script, "--port", String(port), "--label", "unit"], { env }).toString();
      expect(out).toContain(`READY: localhost SSH listener is accepting connections on 127.0.0.1:${port}`);
      const stateDir = join(home, ".elysiumx2-dnis", "unit", "sshd");
      expect(existsSync(join(stateDir, "ssh_host_ed25519_key"))).toBe(true);
      const cfg = readFileSync(join(stateDir, "sshd_config"), "utf8");
      expect(cfg).toContain(`Port ${port}`);
      const listeners = execFileSync("sh", ["-c", `ss -ltn 2>/dev/null | grep ':${port} ' || true`]).toString();
      if (listeners) {
        expect(listeners).toContain(`127.0.0.1:${port}`);
        expect(listeners).not.toContain(`0.0.0.0:${port}`);
      }
      const again = execFileSync("sh", [script, "--port", String(port), "--label", "unit"], { env }).toString();
      expect(again).toContain("Already listening");

      const clientKey = join(home, "client");
      writeFileSync(clientKey, privateKeyPem, { mode: 0o600 });
      writeFileSync(join(home, ".elysiumx2-dnis", "unit", "authorized_keys"), toOpenSshPublicKey(publicKeyPem) + "\n", { mode: 0o600 });
      const login = spawnSync(
        "ssh",
        ["-i", clientKey, "-p", String(port), "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "BatchMode=yes", `${process.env.USER ?? "box"}@127.0.0.1`, "echo LOGIN_OK"],
        { env }
      );
      expect(login.stdout.toString()).toContain("LOGIN_OK");
      expect(execFileSync("sh", [script, "status", "--port", String(port), "--label", "unit"], { env }).toString()).toContain("LISTENING");
    } finally {
      spawnSync("sh", [script, "stop", "--label", "unit"], { env });
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("runs the generated macOS wizard end to end against a local clone and logs in over SSH", async () => {
    const home = mkdtempSync(join(tmpdir(), "dnis-e2e-"));
    const port = 25100 + Math.floor(Math.random() * 2000);
    const gatewayPort = 27200 + Math.floor(Math.random() * 1000);
    const peerPort = 28300 + Math.floor(Math.random() * 1000);
    const env = { ...process.env, HOME: home, ELYSIUM_DNIS_NO_CONNECT: "1", DNIS_GATEWAY_PORT: String(gatewayPort), DNIS_PEER_PORT: String(peerPort) };
    try {
      // Local clone of the working tree (includes not-yet-committed files via a temporary copy of the repo).
      const repoCopy = join(home, "repo-src");
      execFileSync("sh", ["-c", `mkdir -p '${repoCopy}' && git -C '${root}' ls-files -co --exclude-standard | grep -v '^node_modules/' | tar -cf - -T - | tar -xf - -C '${repoCopy}' && ln -s '${join(root, "node_modules")}' '${repoCopy}/node_modules' && cd '${repoCopy}' && git init -q && git add -A ':!node_modules' && git -c user.email=t@t -c user.name=t commit -qm t`], { cwd: root });
      const r = generateWizardCompleteScript({ ...base, platform: "macos", port, repoUrl: "file://" + repoCopy });
      const file = join(home, r.filename);
      writeFileSync(file, r.script);
      const run = spawnSync("sh", [file], { env, cwd: home });
      expect(run.stdout.toString() + run.stderr.toString()).toContain(`READY: localhost SSH listener is accepting connections on 127.0.0.1:${port}`);
      expect(run.status).toBe(0);
      expect(existsSync(join(home, ".ssh", "elysium_mickpister_ed25519"))).toBe(true);
      expect(statSync(join(home, ".ssh", "elysium_mickpister_ed25519")).mode & 0o777).toBe(0o600);
      expect(readFileSync(join(home, ".ssh", "config"), "utf8").startsWith("Include config.d/*.conf")).toBe(true);
      const params = JSON.parse(readFileSync(join(home, ".elysiumx2-dnis", "mickpister", "container-params.json"), "utf8"));
      // No browser ceremony bundle supplied: the wizard generated a real device ceremony identity and persisted it.
      expect(params.browserDistributedId).toBe(base.distributedId);
      const dnisDir = join(home, ".elysiumx2-dnis", "mickpister");
      const evidence = JSON.parse(readFileSync(join(dnisDir, "ceremony-evidence.json"), "utf8"));
      const ceremonyKp = JSON.parse(readFileSync(join(dnisDir, "ceremony-keypair.json"), "utf8"));
      expect(params.distributedId).toBe(evidence.ceremony.distributedId);
      expect(evidence.ceremony.containerPublicKeyPem).toBe(ceremonyKp.classicalPublicKeyPem);
      expect(statSync(join(dnisDir, "ceremony-keypair.json")).mode & 0o777).toBe(0o600);
      // Daemon actually started and serves the ceremony identity (proves ceremony keypair + evidence binding).
      for (let i = 0; i < 60; i++) {
        try { await fetch(`http://127.0.0.1:${gatewayPort}/health`); break; } catch { await new Promise((r) => setTimeout(r, 250)); }
      }
      const health = await fetch(`http://127.0.0.1:${gatewayPort}/health`).then((r) => r.json()) as { canonicalAddress: string; identitySource: string; registered: boolean };
      expect(health.canonicalAddress).toBe(params.distributedId);
      expect(health.identitySource).toBe("ceremony-keypair");
      expect(health.registered).toBe(true);
      expect(params.port).toBe(port);
      const conf = readFileSync(join(home, ".ssh", "config.d", "elysium-mickpister.conf"), "utf8");
      expect(conf).toContain(`Port ${port}`);
      const login = spawnSync(
        "ssh",
        ["-F", join(home, ".ssh", "config.d", "elysium-mickpister.conf"), "-i", join(home, ".ssh", "elysium_mickpister_ed25519"), "-o", "BatchMode=yes", "-o", "UserKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=no", "elysium-mickpister", "echo E2E_LOGIN_OK"],
        { env }
      );
      expect(login.stdout.toString()).toContain("E2E_LOGIN_OK");
      // Re-running is idempotent and does not duplicate authorized_keys.
      const rerun = spawnSync("sh", [file], { env, cwd: home });
      expect(rerun.status).toBe(0);
      const ak = readFileSync(join(home, ".elysiumx2-dnis", "mickpister", "authorized_keys"), "utf8").trim().split("\n");
      expect(ak.length).toBe(1);
    } finally {
      const pidFile = join(home, ".elysiumx2-dnis", "mickpister", "site-daemon.pid");
      if (existsSync(pidFile)) {
        const pid = Number.parseInt(readFileSync(pidFile, "utf8").trim(), 10);
        if (Number.isInteger(pid) && pid > 1) {
          try { process.kill(pid, "SIGTERM"); } catch {}
        }
      }
      spawnSync("sh", [script, "stop", "--label", "mickpister"], { env });
      rmSync(home, { recursive: true, force: true });
    }
  }, 180000);
});
