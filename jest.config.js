/** @type {import('ts-jest/dist/types').InitialOptionsTsJest} */
module.exports = {
  collectCoverage: true,
  collectCoverageFrom: ["<rootDir>/**/*.ts", "!<rootDir>/**/*.test.ts", "!**/dist/**"],
  coverageDirectory: "<rootDir>/../coverage",
  preset: "ts-jest",
  reporters: ["default", "jest-junit"],
  rootDir: "packages",
  // The sandbox's address finder has its own unit tests alongside the packages.
  roots: ["<rootDir>", "<rootDir>/../examples/sandbox"],
  testMatch: ["<rootDir>/**/*.test.ts", "<rootDir>/../examples/sandbox/*.test.ts"],
  moduleNameMapper: {
    "^@keepkey/hdwallet-(.*)": "<rootDir>/hdwallet-$1/src",
  },
  globals: {
    "ts-jest": {
      diagnostics: {
        ignoreCodes: [7016],
      },
    },
  },
  setupFiles: ["fake-indexeddb/auto"],
};
