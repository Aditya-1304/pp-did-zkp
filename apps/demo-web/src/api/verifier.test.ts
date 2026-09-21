import {
  describe,
  expect,
  it,
} from "vitest";

import {
  mapRequestEnvelopeToView,
  mapRequestStateToView,
} from "./verifier";

import type {
  VerifierRequestEnvelopeTransport,
  VerificationRequestStateTransport,
} from "../types/verifier";

function envelope():
  VerifierRequestEnvelopeTransport {
  return {
    request: {
      version:
        "PPDIDZKP-REQUEST-V1",

      request_id:
        "request-123",

      verifier: {
        did:
          "did:web:verifier.example",

        audience:
          "ppdidzkp-demo",
      },

      created_at:
        1_700_000_000,

      expires_at:
        1_700_000_300,

      verification_day:
        19_675,

      nonce:
        "nonce",

      proof_profile:
        "credx-bbs-v1",

      policy: {
        policy_id:
          "employment-eligibility-v1",

        policy_version:
          1,

        education: {
          credential_profile:
            "EducationCredentialV1",

          accepted_definition_digests:
            [
              "education-digest",
            ],

          minimum_isced_level:
            6,

          maximum_isced_level:
            8,
        },

        employment: {
          credential_profile:
            "EmploymentIncomeCredentialV1",

          accepted_definition_digests:
            [
              "employment-digest",
            ],

          minimum_annual_income_inr:
            800_000,
        },

        require_same_holder_binding:
          true,

        require_current_validity:
          true,
      },
    },

    request_digest:
      "digest",

    signature: {
      algorithm:
        "EdDSA",

      verification_method:
        "did:web:verifier.example#request-auth-key",

      value:
        "signature",
    },
  };
}

describe(
  "verifier transport mapping",
  () => {
    it(
      "maps POST envelope into the browser request view",
      () => {
        const view =
          mapRequestEnvelopeToView(
            envelope(),
          );

        expect(
          view.request_id,
        ).toBe(
          "request-123",
        );

        expect(
          view.status,
        ).toBe(
          "ISSUED",
        );

        expect(
          view
            .policy
            .minimum_education_level,
        ).toBe(
          6,
        );

        expect(
          view
            .policy
            .maximum_education_level,
        ).toBe(
          8,
        );

        expect(
          view
            .policy
            .minimum_annual_income_inr,
        ).toBe(
          800_000,
        );

        expect(
          view
            .policy
            .require_current_validity,
        ).toBe(
          true,
        );

        expect(
          view
            .policy
            .require_same_holder_binding,
        ).toBe(
          true,
        );
      },
    );

    it(
      "preserves request status returned by GET state",
      () => {
        const state:
          VerificationRequestStateTransport =
          {
            envelope:
              envelope(),

            status:
              "CONSUMED",
          };

        const view =
          mapRequestStateToView(
            state,
          );

        expect(
          view.status,
        ).toBe(
          "CONSUMED",
        );

        expect(
          view.request_id,
        ).toBe(
          "request-123",
        );
      },
    );
  },
);