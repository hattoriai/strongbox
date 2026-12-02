defmodule Strongbox.EctoCompatTest do
  # Strongbox against Ecto.Encrypted and Ecto.HMAC themselves (Ecto 3.15 and
  # later): each reads what the other writes, and the hashes are the same.
  use ExUnit.Case, async: false
  use ExUnitProperties

  alias Strongbox.{Cipher, Key, TestVault}

  if not Code.ensure_loaded?(Ecto.Encrypted) do
    @moduletag skip: "Ecto.Encrypted needs Ecto 3.15 or later"
  end

  @k32 :binary.copy(<<1>>, 32)
  @k16 :binary.copy(<<2>>, 16)

  @ecto_keys [
    %{tag: "v1", cipher: :aes_256_gcm, key: @k32},
    %{tag: "v2", cipher: :chacha20_poly1305, key: @k32},
    %{tag: "v3", cipher: :aes_128_gcm, key: @k16},
    %{tag: "v4", cipher: :aes_256_ccm, key: @k32},
    %{tag: String.duplicate("t", 255), cipher: :aes_256_gcm, key: @k32}
  ]

  defmodule EctoEncrypted do
    @moduledoc false
    use Ecto.Encrypted

    @impl true
    def keys, do: [%{tag: "v1", cipher: :aes_256_gcm, key: :binary.copy(<<1>>, 32)}]
  end

  defmodule EctoHMAC do
    @moduledoc false
    use Ecto.HMAC

    @impl true
    def key, do: %{algorithm: :sha256, key: :binary.copy(<<9>>, 32)}
  end

  setup do
    on_exit(&TestVault.reset/0)
  end

  defp strongbox_keys(format),
    do: Enum.map(@ecto_keys, &struct!(Key, Map.put(&1, :format, format)))

  describe "values" do
    property "Strongbox reads what Ecto.Encrypted writes, under each of its keys" do
      check all(plaintext <- binary(), key <- member_of(@ecto_keys)) do
        ciphertext = Ecto.Encrypted.encrypt([key], plaintext)

        for format <- [:strongbox, :ecto] do
          assert Cipher.decrypt(strongbox_keys(format), ciphertext, context: "any") ==
                   {:ok, plaintext}
        end
      end
    end

    property "Ecto.Encrypted reads what Strongbox writes in the :ecto format" do
      check all(plaintext <- binary(), key <- member_of(@ecto_keys)) do
        ciphertext = Cipher.encrypt([struct!(Key, Map.put(key, :format, :ecto))], plaintext, [])
        assert Ecto.Encrypted.decrypt(@ecto_keys, ciphertext) == {:ok, plaintext}
      end
    end

    test "Ecto.Encrypted refuses Strongbox's own format, which it doesn't know" do
      ciphertext = Cipher.encrypt(strongbox_keys(:strongbox), "x", [])
      assert Ecto.Encrypted.decrypt(@ecto_keys, ciphertext) == :error
    end

    test "a field of either type loads what the other dumped" do
      Application.put_env(:strongbox, :test_keys, [
        %{tag: "v1", key: @k32, format: :ecto}
      ])

      strongbox = Ecto.ParameterizedType.init(Strongbox.Encrypted, field: :ssn, vault: TestVault)

      {:ok, from_ecto} = Ecto.Type.dump(EctoEncrypted, "123-45-6789")
      assert Ecto.Type.load(strongbox, from_ecto) == {:ok, "123-45-6789"}

      {:ok, from_strongbox} = Ecto.Type.dump(strongbox, "123-45-6789")
      assert Ecto.Type.load(EctoEncrypted, from_strongbox) == {:ok, "123-45-6789"}
    end
  end

  describe "hashes" do
    property "compat: :ecto gives Ecto.HMAC's hash" do
      check all(value <- binary(), algorithm <- member_of([:sha256, :sha512, :sha3_256])) do
        key = :binary.copy(<<9>>, 64)

        Application.put_env(:strongbox, :test_index_keys, [
          %{tag: "h", key: key, algorithm: algorithm}
        ])

        assert TestVault.hash(value, compat: :ecto) ==
                 Ecto.HMAC.hash(%{algorithm: algorithm, key: key}, value)
      end
    end

    test "an index field with compat: :ecto dumps what an Ecto.HMAC field does" do
      index =
        Ecto.ParameterizedType.init(Strongbox.Index,
          field: :email_lookup,
          vault: TestVault,
          compat: :ecto
        )

      assert Ecto.Type.dump(index, "jose@example.com") ==
               Ecto.Type.dump(EctoHMAC, "jose@example.com")
    end
  end
end
