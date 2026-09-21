const complete =
  async () => {
    if (!pending) {
      return;
    }

    clearFeedback();

    setBusy(
      true,
    );

    setStage(
      "issuing",
    );

    try {
      const response =
        await completeIssuance(
          pending.flow_id,
        );

      /*
       * complete_issuance is one-shot in Rust.
       *
       * Once it succeeds there is no pending flow
       * left to reuse.
       */
      setPending(
        null,
      );

      setStage(
        "stored",
      );

      setMessage(
        `Credential stored successfully. Record ${response.created_record_id} is now available in the local wallet.`,
      );

      await onChanged();
    } catch (value) {
      /*
       * Rust removes the pending issuance handle
       * before attempting the final network/crypto
       * operation.
       *
       * Therefore this flow cannot safely be retried
       * with the same flow_id.
       */
      setPending(
        null,
      );

      setStage(
        "authenticate",
      );

      setError(
        `${formatError(
          value,
        )} The issuance flow has ended. Authenticate again to start a new issuance session.`,
      );
    } finally {
      setBusy(
        false,
      );
    }
  };