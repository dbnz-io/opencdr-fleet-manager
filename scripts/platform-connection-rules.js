"use strict";

const { isDeepStrictEqual } = require("node:util");
const { Rules: connectionRules } = require("../infra/platform-connection.json");

module.exports = class PlatformConnectionRules {
  constructor(serverless) {
    this.hooks = {
      // Serverless 4.45 rejects Rules in resources. Add them before it saves the
      // compiled CloudFormation template and the packaged service state.
      "before:aws:package:finalize:saveServiceState": () => {
        const template = serverless.service.provider.compiledCloudFormationTemplate;
        const rules = (template.Rules ??= {});
        for (const [name, definition] of Object.entries(connectionRules)) {
          if (Object.hasOwn(rules, name) && !isDeepStrictEqual(rules[name], definition)) {
            throw new Error("Cannot overwrite conflicting CloudFormation rule " + name);
          }
          rules[name] = definition;
        }
      },
    };
  }
};
