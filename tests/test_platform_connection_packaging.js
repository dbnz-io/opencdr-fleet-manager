"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const { Rules: connectionRules } = require("../infra/platform-connection.json");
const PlatformConnectionRules = require("../scripts/platform-connection-rules.js");

function packageRules(template) {
  const service = { provider: { compiledCloudFormationTemplate: template } };
  const plugin = new PlatformConnectionRules({ service });
  plugin.hooks["before:aws:package:finalize:saveServiceState"]();
}

test("packages the original parameter pairing assertion", () => {
  const template = { Resources: {} };

  packageRules(template);
  assert.deepEqual(template, { Resources: {}, Rules: connectionRules });
});

test("leaves existing rules intact and is safe to rerun", () => {
  const otherRule = { Assertions: [] };
  const template = { Rules: { OtherRule: otherRule } };

  packageRules(template);
  packageRules(template);
  assert.deepEqual(template.Rules, { OtherRule: otherRule, ...connectionRules });
});

test("rejects a conflicting rule instead of replacing it", () => {
  const template = { Rules: { PlatformConnectionInputPair: { Assertions: [] } } };

  assert.throws(() => packageRules(template), /conflicting CloudFormation rule/);
});
