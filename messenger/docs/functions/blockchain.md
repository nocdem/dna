# Blockchain Functions

**Directory:** `blockchain/`

Modular blockchain interface for the retained EOL DNA Connect client. See [current component scope](../../CLAUDE.md); these external-chain wallet APIs do not assert Nodus chain support or current service availability.

> **API shift (since v0.7.x):** wallet lifecycle moved from file-based (`_create_from_seed` + `_save` + `_load` + `_get_address`) to pure seed-derivation. Each chain now exposes `_generate(seed, &wallet_t)` as the only wallet-lifecycle entry point; storage is caller-managed. The cross-chain entry points are `blockchain_derive_wallets_from_seed()` and `blockchain_send_tokens_with_seed()`. The legacy file-based API (`wallet_read_cellframe_*`, `eth_wallet_save/load`, `sol_wallet_save/load`, `trx_wallet_save/load`, `blockchain_create_*`, `blockchain_list_wallets`, `blockchain_send_tokens`) has been removed.

---

## 14. Blockchain - Common Interface

### 14.1 Blockchain Interface (`blockchain.h`)

| Function | Description |
|----------|-------------|
| `int blockchain_register(const blockchain_ops_t*)` | Register blockchain implementation |
| `const blockchain_ops_t* blockchain_get(const char*)` | Get blockchain by name |
| `const blockchain_ops_t* blockchain_get_by_type(blockchain_type_t)` | Get blockchain by type |
| `int blockchain_get_all(const blockchain_ops_t**, int)` | Get all registered blockchains |
| `int blockchain_init_all(void)` | Initialize all blockchains |
| `void blockchain_cleanup_all(void)` | Cleanup all blockchains |
| `int blockchain_query_tx_status(const char *chain, const char *txhash, int *status_out)` | Query TX status by chain name (convenience wrapper) |

### 14.2 Transfer Verification Cache (`database/wallet_cache.h`)

| Function | Description |
|----------|-------------|
| `int wallet_cache_get_tx_status(const char *tx_hash, int *status_out)` | Get cached TX status (0=pending, 1=verified, 2=denied) |
| `int wallet_cache_save_tx_status(const char *tx_hash, const char *chain, int status)` | Save TX verification status to cache |

### 14.2 Blockchain Wallet (`blockchain_wallet.h`)

Cross-chain wallet façade. Seed-derivation only — no file-based wallets.

| Function | Description |
|----------|-------------|
| `const char* blockchain_type_name(blockchain_type_t)` | Get blockchain name string |
| `const char* blockchain_type_ticker(blockchain_type_t)` | Get blockchain ticker |
| `int blockchain_derive_wallets_from_seed(const uint8_t*, const char*, const char*, blockchain_wallet_list_t**)` | Derive all chains' addresses on-demand from BIP39 seed |
| `void blockchain_wallet_list_free(blockchain_wallet_list_t*)` | Free derived wallet list |
| `int blockchain_get_balance(blockchain_type_t, const char*, blockchain_balance_t*)` | Get wallet balance by address |
| `bool blockchain_validate_address(blockchain_type_t, const char*)` | Validate address format per chain |
| `int blockchain_estimate_eth_gas(int, blockchain_gas_estimate_t*)` | Estimate ETH gas fee (also reused by BSC) |
| `int blockchain_send_tokens_with_seed(blockchain_type_t, const uint8_t*, const char*, const char*, const char*, const char*, int, char*)` | Send tokens; derives signing key from seed on the fly (no file I/O) |

---

## 15. Blockchain - Cellframe (`blockchain/cellframe/`)

Cellframe blockchain integration with Dilithium post-quantum signatures.

### 15.1 Cellframe Wallet Types (`cellframe_wallet.h`)

Types only — `cellframe_wallet_t` struct + `wallet_sig_type_t` enum (Dilithium / Picnic / Bliss / Tesla). No function declarations live here any more; the legacy `wallet_read_*` / `wallet_list_*` file-based API was removed when Cellframe wallets moved to seed-derivation.

### 15.1a Cellframe Wallet Creation (`cellframe_wallet_create.h`)

Seed-derivation entry points for Cellframe wallets.

| Function | Description |
|----------|-------------|
| `int cellframe_derive_seed_from_mnemonic(const char *mnemonic, uint8_t cf_seed[])` | Derive Cellframe-specific seed from BIP39 mnemonic |
| `int cellframe_wallet_derive_address(const uint8_t *cf_seed, char *address_out)` | Derive address only (no private key) |
| `int cellframe_wallet_derive_keys(const uint8_t *cf_seed, cellframe_wallet_t **wallet_out)` | Derive full wallet (address + Dilithium keypair) |
| `int cellframe_send_with_wallet(const cellframe_wallet_t *wallet, const char *net, const char *to, uint256_t amount, const char *token, char *tx_hash_out)` | Build, sign, and submit a Cellframe TX using a derived wallet |
| `void wallet_free(cellframe_wallet_t *wallet)` | Free wallet structure (zeroes private key) |

### 15.2 Cellframe Address (`cellframe_addr.h`)

| Function | Description |
|----------|-------------|
| `int cellframe_addr_from_pubkey(const uint8_t*, size_t, uint64_t, char*)` | Generate address from pubkey |
| `int cellframe_addr_for_identity(const char*, uint64_t, char*)` | Get address for DNA identity |
| `int cellframe_addr_to_str(const void*, char*, size_t)` | Convert binary to base58 |
| `int cellframe_addr_from_str(const char*, void*)` | Parse base58 to binary |

### 15.3 Cellframe RPC (`cellframe_rpc.h`)

| Function | Description |
|----------|-------------|
| `int cellframe_rpc_call(const cellframe_rpc_request_t*, cellframe_rpc_response_t**)` | Make RPC call |
| `int cellframe_rpc_get_tx(const char*, const char*, cellframe_rpc_response_t**)` | Get transaction details |
| `int cellframe_rpc_get_block(const char*, uint64_t, cellframe_rpc_response_t**)` | Get block details |
| `int cellframe_rpc_get_balance(const char*, const char*, const char*, cellframe_rpc_response_t**)` | Get wallet balance |
| `int cellframe_rpc_get_utxo(const char*, const char*, const char*, cellframe_rpc_response_t**)` | Get UTXOs |
| `int cellframe_rpc_submit_tx(const char*, const char*, const char*, cellframe_rpc_response_t**)` | Submit transaction |
| `int cellframe_rpc_get_tx_history(const char*, const char*, cellframe_rpc_response_t**)` | Get transaction history |
| `void cellframe_rpc_response_free(cellframe_rpc_response_t*)` | Free RPC response |
| `int cellframe_verify_registration_tx(const char*, const char*, const char*)` | Verify DNA registration tx |

### 15.4 Cellframe Transaction Builder (`cellframe_tx_builder.h`)

| Function | Description |
|----------|-------------|
| `cellframe_tx_builder_t* cellframe_tx_builder_new(void)` | Create transaction builder |
| `void cellframe_tx_builder_free(cellframe_tx_builder_t*)` | Free transaction builder |
| `int cellframe_tx_set_timestamp(cellframe_tx_builder_t*, uint64_t)` | Set transaction timestamp |
| `int cellframe_tx_add_in(cellframe_tx_builder_t*, const cellframe_hash_t*, uint32_t)` | Add input |
| `int cellframe_tx_add_out(cellframe_tx_builder_t*, const cellframe_addr_t*, uint256_t)` | Add output (native) |
| `int cellframe_tx_add_out_ext(cellframe_tx_builder_t*, const cellframe_addr_t*, uint256_t, const char*)` | Add output (token) |
| `int cellframe_tx_add_fee(cellframe_tx_builder_t*, uint256_t)` | Add fee output |
| `int cellframe_tx_add_tsd(cellframe_tx_builder_t*, uint16_t, const uint8_t*, size_t)` | Add TSD data |
| `const uint8_t* cellframe_tx_get_signing_data(cellframe_tx_builder_t*, size_t*)` | Get data for signing |
| `const uint8_t* cellframe_tx_get_data(cellframe_tx_builder_t*, size_t*)` | Get complete tx data |
| `int cellframe_tx_add_signature(cellframe_tx_builder_t*, const uint8_t*, size_t)` | Add signature |
| `int cellframe_uint256_from_str(const char*, uint256_t*)` | Parse CELL to datoshi |
| `int cellframe_uint256_scan_uninteger(const char*, uint256_t*)` | Parse raw datoshi |
| `int cellframe_hex_to_bin(const char*, uint8_t*, size_t)` | Hex to binary |

### 15.5 Cellframe DEX (`cellframe_dex.h`)

| Function | Description |
|----------|-------------|
| `int cell_dex_get_quotes(const char*, const char*, const char*, const char*, cell_dex_quote_t*, int, int*)` | Get swap quote via order book simulation |
| `int cell_dex_list_pairs(char***, int*)` | List available swap pairs |
| `void cell_dex_free_pairs(char**, int)` | Free pairs array |

---

## 16. Blockchain - Ethereum (`blockchain/ethereum/`)

Ethereum blockchain with secp256k1 ECDSA signatures.

### 16.1 Ethereum Wallet (`eth_wallet.h`)

Seed-derived only. Save/load/get-from-file removed; caller holds `eth_wallet_t` in memory.

| Function | Description |
|----------|-------------|
| `int eth_wallet_generate(const uint8_t*, size_t, eth_wallet_t*)` | Generate wallet from BIP39 seed (BIP-44 path `m/44'/60'/0'/0/0`) |
| `void eth_wallet_clear(eth_wallet_t*)` | Securely wipe private key from memory |
| `int eth_address_from_private_key(const uint8_t*, uint8_t*)` | Derive address from privkey |
| `int eth_address_to_hex(const uint8_t*, char*)` | Format checksummed hex |
| `bool eth_validate_address(const char*)` | Validate address format |
| `int eth_rpc_get_balance(const char*, char*, size_t)` | Get ETH balance |
| `int eth_rpc_set_endpoint(const char*)` | Set RPC endpoint |
| `const char* eth_rpc_get_endpoint(void)` | Get RPC endpoint |
| `int eth_rpc_get_transactions(const char*, eth_transaction_t**, int*)` | Get native ETH transaction history |
| `int eth_rpc_get_token_transactions(const char*, const char*, uint8_t, eth_transaction_t**, int*)` | Get ERC-20 token transaction history |
| `void eth_rpc_free_transactions(eth_transaction_t*, int)` | Free transactions |

### 16.2 Ethereum Transactions (`eth_tx.h`)

| Function | Description |
|----------|-------------|
| `int eth_tx_get_nonce(const char*, uint64_t*)` | Get transaction nonce |
| `int eth_tx_get_gas_price(uint64_t*)` | Get current gas price |
| `int eth_tx_estimate_gas(const char*, const char*, const char*, uint64_t*)` | Estimate gas |
| `void eth_tx_init_transfer(eth_tx_t*, uint64_t, uint64_t, const uint8_t*, const uint8_t*, uint64_t)` | Init transfer tx |
| `int eth_tx_sign(const eth_tx_t*, const uint8_t*, eth_signed_tx_t*)` | Sign transaction |
| `int eth_tx_send(const eth_signed_tx_t*, char*)` | Broadcast transaction |
| `int eth_send_eth(const uint8_t*, const char*, const char*, const char*, char*)` | Send ETH |
| `int eth_send_eth_with_gas(const uint8_t*, const char*, const char*, const char*, int, char*)` | Send with gas preset |
| `int eth_parse_amount(const char*, uint8_t*)` | Parse amount to wei |
| `int eth_parse_address(const char*, uint8_t*)` | Parse hex address |

### 16.3 ERC-20 Token (`eth_erc20.h`)

| Function | Description |
|----------|-------------|
| `int eth_erc20_get_token(const char*, eth_erc20_token_t*)` | Get token info by symbol |
| `bool eth_erc20_is_supported(const char*)` | Check if token symbol is supported |
| `int eth_erc20_get_balance(const char*, const char*, uint8_t, char*, size_t)` | Get ERC-20 token balance |
| `int eth_erc20_get_balance_by_symbol(const char*, const char*, char*, size_t)` | Get balance by symbol |
| `int eth_erc20_encode_transfer(const char*, const char*, uint8_t, uint8_t*, size_t)` | Encode transfer call data |
| `int eth_erc20_encode_balance_of(const char*, uint8_t*, size_t)` | Encode balanceOf call data |
| `int eth_erc20_send(const uint8_t*, const char*, const char*, const char*, const char*, uint8_t, int, char*)` | Send ERC-20 tokens |
| `int eth_erc20_send_by_symbol(const uint8_t*, const char*, const char*, const char*, const char*, int, char*)` | Send tokens by symbol |
| `int eth_erc20_encode_approve(const char*, uint8_t*, size_t)` | Encode approve(MAX_UINT256) call data |
| `int eth_erc20_get_allowance(const char*, const char*, const char*, char*, size_t)` | Get ERC-20 allowance |
| `bool eth_erc20_has_sufficient_allowance(const char*, const char*, const char*)` | Check non-zero allowance |
| `int eth_erc20_approve(const uint8_t*, const char*, const char*, const char*, int, char*)` | Send approve TX |
| `int eth_weth_deposit(const uint8_t*, const char*, const char*, int, char*)` | Wrap ETH to WETH |

### 16.4 Ethereum DEX (`eth_dex.h`)

| Function | Description |
|----------|-------------|
| `int eth_dex_get_quotes(const char*, const char*, const char*, const char*, eth_dex_quote_t*, int, int*)` | Get Uniswap/PancakeSwap quotes |
| `int eth_dex_list_pairs(char***, int*)` | List available swap pairs |
| `void eth_dex_free_pairs(char**, int)` | Free pairs array |
| `int eth_dex_execute_swap(const eth_wallet_t*, const char*, const char*, const char*, eth_dex_swap_result_t*)` | Execute best-price swap via Uniswap/PancakeSwap router |

### 16.5 EIP-712 Typed Data Signing (`eth_eip712.h`)

| Function | Description |
|----------|-------------|
| `int eip712_compute_domain_separator(const char*, const char*, uint64_t, const char*, uint8_t[32])` | Compute EIP-712 domain separator hash |
| `int eip712_sign_typed_data(const uint8_t[32], const uint8_t[32], const uint8_t[32], uint8_t[65])` | Sign EIP-712 typed data with secp256k1 |
| `int eth_hex_to_bytes(const char*, uint8_t*, size_t)` | Parse hex string to bytes |
| `void eth_decimal_to_uint256(const char*, uint8_t[32])` | Convert decimal string to uint256 big-endian |

---

## 17. Blockchain - Solana (`blockchain/solana/`)

Solana blockchain with Ed25519 signatures.

### 17.1 Solana Wallet and RPC (`sol_wallet.h`, `sol_rpc.h`)

Seed-derived only.

| Function | Description |
|----------|-------------|
| `int sol_wallet_generate(const uint8_t*, size_t, sol_wallet_t*)` | Generate wallet from BIP39 seed |
| `void sol_wallet_clear(sol_wallet_t*)` | Securely wipe private key from memory |
| `int sol_pubkey_to_address(const uint8_t*, char*)` | Public key to base58 |
| `int sol_address_to_pubkey(const char*, uint8_t*)` | Base58 to public key |
| `bool sol_validate_address(const char*)` | Validate address format |
| `int sol_sign_message(const uint8_t*, size_t, const uint8_t*, const uint8_t*, uint8_t*)` | Sign message |
| `void sol_rpc_set_endpoint(const char*)` | Set RPC endpoint |
| `const char* sol_rpc_get_endpoint(void)` | Get RPC endpoint |
| `int sol_rpc_get_transactions(const char *address, sol_transaction_t **txs_out, int *count_out, const char **known_hashes, int known_count)` | Get transaction history with endpoint rotation; matching known signatures are skipped before detail fetch. Pass `NULL, 0` to disable cache skipping. |
| `void sol_rpc_free_transactions(sol_transaction_t*, int)` | Free transactions array |

### 17.2 Solana Transactions (`sol_tx.h`)

| Function | Description |
|----------|-------------|
| `int sol_tx_build_transfer(const sol_wallet_t*, const uint8_t*, uint64_t, const uint8_t*, uint8_t*, size_t, size_t*)` | Build transfer tx |
| `int sol_tx_send_lamports(const sol_wallet_t*, const char*, uint64_t, char*, size_t)` | Send in lamports |
| `size_t sol_base64_encode(const uint8_t*, size_t, char*)` | Base64 encode binary data |

### 17.3 Solana DEX (`sol_dex.h`)

| Function | Description |
|----------|-------------|
| `int sol_dex_get_quotes(const char*, const char*, const char*, const char*, sol_dex_quote_t*, int, int*)` | Get Jupiter DEX quotes |
| `int sol_dex_list_pairs(char***, int*)` | List available swap pairs |
| `void sol_dex_free_pairs(char**, int)` | Free pairs array |
| `int sol_dex_execute_swap(const sol_wallet_t*, const char*, const char*, const char*, sol_dex_swap_result_t*)` | Execute DEX swap via Jupiter |

### 17.4 SPL Token (`sol_spl.h`)

| Function | Description |
|----------|-------------|
| `int sol_spl_get_token(const char*, sol_spl_token_t*)` | Get token info by symbol |
| `bool sol_spl_is_supported(const char*)` | Check if token symbol is supported |
| `int sol_spl_get_balance(const char*, const char*, uint8_t, char*, size_t)` | Get SPL token balance |
| `int sol_spl_get_balance_by_symbol(const char*, const char*, char*, size_t)` | Get SPL token balance by symbol |
| `int sol_spl_derive_ata(const uint8_t*, const uint8_t*, uint8_t*)` | Derive Associated Token Account (PDA) |
| `int sol_spl_check_ata(const char*, bool*)` | Check if ATA exists on-chain |
| `int sol_spl_send(const sol_wallet_t*, const char*, const char*, const char*, uint8_t, char*, size_t)` | Send SPL tokens (with auto ATA creation) |
| `int sol_spl_send_by_symbol(const sol_wallet_t*, const char*, const char*, const char*, char*, size_t)` | Send SPL tokens by symbol |
| `int sol_spl_estimate_fee(const char*, const char*, const char*, uint64_t*, bool*)` | Estimate SPL transfer fee |

---

## 18. Blockchain - TRON (`blockchain/tron/`)

TRON blockchain with secp256k1 signatures.

### 18.1 TRON Wallet (`trx_wallet.h`)

Seed-derived only.

| Function | Description |
|----------|-------------|
| `int trx_wallet_generate(const uint8_t*, size_t, trx_wallet_t*)` | Generate wallet from BIP39 seed |
| `void trx_wallet_clear(trx_wallet_t*)` | Securely wipe private key from memory |
| `int trx_address_from_pubkey(const uint8_t*, uint8_t*)` | Derive address from pubkey |
| `int trx_address_to_base58(const uint8_t*, char*, size_t)` | Encode address as base58 |
| `int trx_address_from_base58(const char*, uint8_t*)` | Decode base58 address |
| `bool trx_validate_address(const char*)` | Validate address format |
| `int trx_rpc_set_endpoint(const char*)` | Set RPC endpoint |
| `const char* trx_rpc_get_endpoint(void)` | Get RPC endpoint |
| `int trx_rpc_get_transactions(const char*, trx_transaction_t**, int*)` | Get transaction history |
| `void trx_rpc_free_transactions(trx_transaction_t*, int)` | Free transactions array |

### 18.2 TRON Transactions (`trx_tx.h`)

| Function | Description |
|----------|-------------|
| `int trx_tx_create_transfer(const char*, const char*, uint64_t, trx_tx_t*)` | Create TRX transfer |
| `int trx_tx_create_trc20_transfer(const char*, const char*, const char*, const char*, trx_tx_t*)` | Create TRC-20 transfer |
| `int trx_tx_sign(const trx_tx_t*, const uint8_t*, trx_signed_tx_t*)` | Sign transaction |
| `int trx_tx_broadcast(const trx_signed_tx_t*, char*)` | Broadcast transaction |
| `int trx_send_trx(const uint8_t*, const char*, const char*, const char*, char*)` | Send TRX |
| `int trx_parse_amount(const char*, uint64_t*)` | Parse TRX to SUN |
| `int trx_hex_to_base58(const char*, char*, size_t)` | Hex to base58 |
| `int trx_base58_to_hex(const char*, char*, size_t)` | Base58 to hex |

---

## 19. Blockchain - BSC (`blockchain/bsc/`)

BNB Smart Chain. EVM-compatible — reuses Ethereum's secp256k1 key derivation, address format, and signing path. The same BIP39 seed yields the same 0x-address on both ETH and BSC (BIP-44 path `m/44'/60'/0'/0/0`).

### 19.1 BSC Wallet (`bsc_wallet.h`)

Thin aliases over `eth_wallet_*`. `bsc_wallet_t` is a typedef for `eth_wallet_t`.

| Function | Description |
|----------|-------------|
| `static inline int bsc_wallet_generate(...)` | Alias of `eth_wallet_generate()` |
| `static inline void bsc_wallet_clear(...)` | Alias of `eth_wallet_clear()` |
| `static inline bool bsc_validate_address(...)` | Alias of `eth_validate_address()` |

### 19.2 BSC Transactions (`bsc_tx.h`)

| Function | Description |
|----------|-------------|
| `int bsc_tx_get_nonce(const char*, uint64_t*)` | Get transaction nonce |
| `int bsc_tx_get_gas_price(uint64_t*)` | Get current BSC gas price |
| `int bsc_tx_send(const eth_signed_tx_t*, char*)` | Broadcast (reuses ETH signed-tx type) |
| `int bsc_send_bnb_with_gas(...)` | Send BNB with gas preset |

### 19.3 BSC RPC (`bsc_rpc.h`)

| Function | Description |
|----------|-------------|
| `int bsc_rpc_get_balance(const char*, char*, size_t)` | Get BNB balance |
| `int bsc_rpc_set_endpoint(const char*)` | Set RPC endpoint |
| `const char* bsc_rpc_get_endpoint(void)` | Get RPC endpoint |
| `int bsc_rpc_get_transactions(const char*, bsc_transaction_t**, int*)` | Get native BNB tx history |
| `int bsc_rpc_get_token_transactions(const char*, const char*, uint8_t, bsc_transaction_t**, int*)` | Get BEP-20 tx history |
| `void bsc_rpc_free_transactions(bsc_transaction_t*, int)` | Free transactions array |

### 19.4 BEP-20 Token (`bsc_bep20.h`)

BSC's equivalent of ERC-20 (same ABI).

| Function | Description |
|----------|-------------|
| `int bsc_bep20_get_token(const char*, bsc_bep20_token_t*)` | Get token info by symbol |
| `bool bsc_bep20_is_supported(const char*)` | Check if BEP-20 symbol is supported |
| `int bsc_bep20_get_balance(const char*, const char*, uint8_t, char*, size_t)` | Get BEP-20 balance |
| `int bsc_bep20_get_balance_by_symbol(const char*, const char*, char*, size_t)` | Get balance by symbol |
| `int bsc_bep20_send(const uint8_t*, const char*, const char*, const char*, const char*, uint8_t, int, char*)` | Send BEP-20 tokens |
| `int bsc_bep20_send_by_symbol(const uint8_t*, const char*, const char*, const char*, const char*, int, char*)` | Send by symbol |
