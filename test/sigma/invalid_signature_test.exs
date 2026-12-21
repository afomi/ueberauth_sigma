defmodule Sigma.InvalidSignatureTest do
  @moduledoc "Invalid signatures must never verify. Guards the patched curvy."
  use ExUnit.Case, async: true

  # r = s = 0, DER and compact, and bytes that don't parse.
  @invalid [<<0x30, 6, 2, 1, 0, 2, 1, 0>>, <<27, 0::512>>, <<31, 0::512>>, "not a signature"]

  test "a token with an invalid signature is refused" do
    pubkey = BSV.KeyPair.new().pubkey |> BSV.PubKey.to_binary() |> Base.encode16(case: :lower)
    timestamp = DateTime.utc_now() |> DateTime.to_iso8601()

    for signature <- @invalid do
      token = Enum.join([pubkey, "bsm", timestamp, "/token", Base.encode64(signature)], "|")
      assert Sigma.BitcoinAuth.verify(token, "/token") == {:error, :invalid}
    end
  end
end
