use anchor_lang::prelude::*;
use anchor_lang::system_program;

pub mod classical;
pub mod message;
pub mod pq_hash;
pub mod verifier;
#[cfg(feature = "wots-v2")]
pub mod wots_v2;
#[cfg(feature = "wots-v3")]
pub mod wots_v3;

// EN: Replace with your deployed Program ID (run `anchor keys sync` after `anchor build`)
// TR: Deploy ettikten sonra kendi Program ID'niz ile guncelleyin (`anchor keys sync`)
declare_id!("GaKVZ4SNZTMFq9VZoucn925aHCe6mVrT4PQjHK1AoP1b");

/// Seed prefixes for Program Derived Addresses (PDAs)
/// PDA adresleri icin sabit tohum (seed) on ekleri
pub const VAULT_STATE_SEED: &[u8] = b"vault_state";
pub const VAULT_SEED: &[u8] = b"vault";
pub const SIG_BUFFER_SEED: &[u8] = b"sig_buffer";
use verifier::PqVerifier;
/// Largest signature the active verifier accepts (wots-v3: 2146 + 14 * 32 = 2594 bytes).
pub const MAX_SIG_LEN: usize = verifier::ActiveVerifier::MAX_SIGNATURE_LEN;
/// Capacity of the signature buffer account (must be >= MAX_SIG_LEN).
pub const SIG_BUFFER_CAPACITY: usize = 2594;
const _: () = assert!(MAX_SIG_LEN <= SIG_BUFFER_CAPACITY);

/// Cluster tag compiled into this build (exported in the IDL for clients).
#[constant]
pub const CLUSTER_TAG: [u8; 32] = message::CLUSTER_TAG;

#[program]
pub mod stateful_vault {
    use super::*;

    /// ========================================================================
    /// 1. INITIALIZE
    /// EN: Creates a new stateful post-quantum vault for `owner`.
    ///     Stores the Merkle/PQ `public_key_root`, sets `current_index = 0`,
    ///     and records `max_signatures` and PDA bumps.
    /// TR: `owner` icin yeni bir durumlu kuantum-sonrasi kasa olusturur.
    ///     Merkle/PQ acik anahtar kokunu (`public_key_root`) kaydeder,
    ///     `current_index` degerini 0'a ayarlar ve PDA bump degerlerini saklar.
    /// ========================================================================
    pub fn initialize(
        ctx: Context<Initialize>,
        root: [u8; 32],
        public_seed: [u8; 32],
        depth: u8,
        max_sigs: u64,
        classical_kind: ClassicalKind,
        classical_pubkey: [u8; classical::CLASSICAL_PUBKEY_LEN],
    ) -> Result<()> {
        match classical_kind {
            // Reject the obviously invalid all-zero key (a wrong key would lock the vault:
            // spends need BOTH signatures). Clients must derive it from the classical seed.
            ClassicalKind::Secp256k1 => require!(
                classical_pubkey != [0u8; classical::CLASSICAL_PUBKEY_LEN],
                VaultError::InvalidClassicalKey
            ),
            // The classical half is the owner's Ed25519 transaction signature; no extra key is stored.
            ClassicalKind::Ed25519Owner => require!(
                classical_pubkey == [0u8; classical::CLASSICAL_PUBKEY_LEN],
                VaultError::InvalidClassicalKey
            ),
        }
        require!(
            depth >= 1 && depth <= <verifier::ActiveVerifier as PqVerifier>::MAX_DEPTH,
            VaultError::InvalidTreeDepth
        );
        // At least 2 leaves: the last leaf is reserved for the PQ-authorized `close`.
        require!(max_sigs >= 2, VaultError::InvalidMaxSignatures);
        // The tree only has 2^depth leaves.
        require!(max_sigs <= (1u64 << depth), VaultError::MaxSignaturesExceedsTree);

        let vault_state = &mut ctx.accounts.vault_state;
        vault_state.owner = ctx.accounts.owner.key();
        vault_state.public_key_root = root;
        vault_state.public_seed = public_seed;
        vault_state.depth = depth;
        vault_state.classical_pubkey = classical_pubkey;
        vault_state.classical_kind = classical_kind;
        vault_state.current_index = 0;
        vault_state.max_signatures = max_sigs;
        vault_state.bump = ctx.bumps.vault_state;
        vault_state.vault_bump = ctx.bumps.vault;

        emit!(VaultInitialized {
            vault_state: vault_state.key(),
            vault: ctx.accounts.vault.key(),
            owner: vault_state.owner,
            public_key_root: root,
            public_seed,
            depth,
            classical_kind,
            classical_pubkey,
            max_signatures: max_sigs,
        });

        Ok(())
    }

    /// ========================================================================
    /// 2. DEPOSIT
    /// EN: Transfers `amount` lamports of SOL from `depositor` into the
    ///     program-owned `vault` PDA. Anyone can deposit into a vault.
    /// TR: `depositor` hesabindan `amount` lamport SOL'u program kontrolundeki
    ///     `vault` PDA'sina aktarir. Herhangi bir kullanici kasaya SOL yatirabilir.
    /// ========================================================================
    pub fn deposit(ctx: Context<Deposit>, amount: u64) -> Result<()> {
        require!(amount > 0, VaultError::InvalidAmount);
        // The vault PDA holds no data; it must end up rent-exempt (never 0 < bal < min).
        let after = ctx.accounts.vault.lamports().checked_add(amount).ok_or(VaultError::ArithmeticOverflow)?;
        require!(after >= Rent::get()?.minimum_balance(0), VaultError::VaultBelowRentExempt);

        let cpi_ctx = CpiContext::new(
            ctx.accounts.system_program.key(),
            system_program::Transfer {
                from: ctx.accounts.depositor.to_account_info(),
                to: ctx.accounts.vault.to_account_info(),
            },
        );
        system_program::transfer(cpi_ctx, amount)?;

        emit!(VaultDeposited {
            vault_state: ctx.accounts.vault_state.key(),
            vault: ctx.accounts.vault.key(),
            depositor: ctx.accounts.depositor.key(),
            amount,
            new_balance: ctx.accounts.vault.lamports(),
        });

        Ok(())
    }

    /// ========================================================================
    /// 3. SPEND
    /// EN: Authorizes a SOL withdrawal from the `vault` PDA to `destination`
    ///     using a stateful hash-based signature at `index`:
    ///       1. Checks `current_index < max_signatures`
    ///       2. Checks `index == current_index` (strict replay protection)
    ///       3. Rebuilds the canonical spend message on-chain
    ///       4. Verifies the PQ signature via `verifier::verify_pq_signature`
    ///       5. Transfers `amount` lamports from `vault` PDA to `destination`
    ///       6. Increments `current_index` on-chain
    ///
    ///     Recovery is effortless: any restored wallet simply fetches
    ///     `VaultState` from Solana and reads `current_index`.
    ///
    /// TR: `index` konumundaki durumlu hash-tabanli imza ile `vault` PDA'sindan
    ///     `destination` adresine SOL harcamasina yetki verir:
    ///       1. `current_index < max_signatures` kontrolu
    ///       2. `index == current_index` kontrolu (kesin tekrar kullanma korumasi)
    ///       3. `message` iceriginin kanonik harcama niyetiyle eslesmesi
    ///       4. `verifier::verify_pq_signature` ile PQ imza dogrulamasi
    ///       5. `vault` PDA'sindan `destination` hesabina SOL transferi
    ///       6. Zincir ustundeki `current_index` sayacinin 1 artirilmasi
    ///
    ///     Kurtarma (recovery) cok basittir: Cuzdan sadece `VaultState` hesabini
    ///     zincirden okuyup `current_index` degerini alir.
    /// ========================================================================
    pub fn spend(
        ctx: Context<Spend>,
        amount: u64,
        index: u64,
        signature: Vec<u8>,
        classical_sig: Option<[u8; classical::CLASSICAL_SIG_LEN]>,
    ) -> Result<()> {
        process_spend(
            &mut ctx.accounts.vault_state,
            &ctx.accounts.vault,
            &ctx.accounts.destination.to_account_info(),
            &ctx.accounts.system_program,
            amount,
            index,
            &signature,
            classical_sig.as_ref(),
            ctx.accounts.owner.as_ref(),
        )
    }

    /// ========================================================================
    /// 3b. SIGNATURE BUFFER (for signatures too large for a single tx)
    /// EN: A Solana tx is capped at 1232 bytes. A depth-10 signature (882 B)
    ///     plus accounts, the Ed25519 fee-payer signature and a compute-budget
    ///     ix does not fit. The payer therefore opens a per-(vault, payer)
    ///     buffer PDA, writes the signature in chunks, and calls
    ///     `spend_from_buffer`, which verifies, spends and closes the buffer
    ///     (rent refunded to the payer). The buffer is NOT trusted: it is just
    ///     bytes; the PQ verification is identical to `spend`.
    /// TR: Buyuk imzalar icin imza tamponu PDA'si (parcali yazma + harcama).
    /// ========================================================================
    pub fn open_sig_buffer(ctx: Context<OpenSigBuffer>, total_len: u16, first_chunk: Vec<u8>) -> Result<()> {
        // The buffer length is dictated by the vault's stored tree depth.
        require!(
            (total_len as usize) == <verifier::ActiveVerifier as PqVerifier>::signature_len(ctx.accounts.vault_state.depth)
                && (total_len as usize) <= MAX_SIG_LEN,
            VaultError::InvalidSignatureFormat
        );
        require!(first_chunk.len() <= total_len as usize, VaultError::InvalidSignatureFormat);
        let buf = &mut ctx.accounts.sig_buffer;
        buf.authority = ctx.accounts.payer.key();
        buf.vault_state = ctx.accounts.vault_state.key();
        buf.bump = ctx.bumps.sig_buffer;
        // First chunk rides along with open so a v3 spend/close needs one tx fewer.
        let mut data = vec![0u8; total_len as usize];
        data[..first_chunk.len()].copy_from_slice(&first_chunk);
        buf.data = data;
        Ok(())
    }

    pub fn write_sig_buffer(ctx: Context<WriteSigBuffer>, offset: u16, chunk: Vec<u8>) -> Result<()> {
        let buf = &mut ctx.accounts.sig_buffer;
        let start = offset as usize;
        let end = start
            .checked_add(chunk.len())
            .ok_or(VaultError::ArithmeticOverflow)?;
        require!(end <= buf.data.len(), VaultError::InvalidSignatureFormat);
        buf.data[start..end].copy_from_slice(&chunk);
        Ok(())
    }

    pub fn close_sig_buffer(_ctx: Context<CloseSigBuffer>) -> Result<()> {
        Ok(())
    }

    pub fn spend_from_buffer(
        ctx: Context<SpendFromBuffer>,
        amount: u64,
        index: u64,
        classical_sig: Option<[u8; classical::CLASSICAL_SIG_LEN]>,
    ) -> Result<()> {
        let signature = core::mem::take(&mut ctx.accounts.sig_buffer.data);
        process_spend(
            &mut ctx.accounts.vault_state,
            &ctx.accounts.vault,
            &ctx.accounts.destination.to_account_info(),
            &ctx.accounts.system_program,
            amount,
            index,
            &signature,
            classical_sig.as_ref(),
            ctx.accounts.owner.as_ref(),
        )
    }

    /// ========================================================================
    /// 4. CLOSE (PQ-authorized)
    /// EN: Requires a valid PQ signature at `current_index` over a canonical
    ///     CLOSE message that binds the recipient of the remaining funds.
    ///     Drains the `vault` PDA to `destination` and closes `VaultState`
    ///     (rent also to `destination`). An Ed25519 key alone can no longer
    ///     drain the vault. The last leaf (max_signatures - 1) is reserved
    ///     for close so funds can never be locked by exhausting the tree.
    /// TR: `vault` PDA'sinda kalan tum SOL'u `owner` hesabina iade eder ve
    ///     `VaultState` hesabini kapatarak kira (rent) bakiyesini geri alir.
    /// ========================================================================
    pub fn close(
        ctx: Context<Close>,
        index: u64,
        signature: Vec<u8>,
        classical_sig: Option<[u8; classical::CLASSICAL_SIG_LEN]>,
    ) -> Result<()> {
        process_close(
            &mut ctx.accounts.vault_state,
            &ctx.accounts.vault,
            &ctx.accounts.destination.to_account_info(),
            &ctx.accounts.system_program,
            index,
            &signature,
            classical_sig.as_ref(),
            ctx.accounts.owner.as_ref(),
        )
    }

    /// Same as `close` but reads the PQ signature from the payer's signature buffer.
    pub fn close_from_buffer(
        ctx: Context<CloseFromBuffer>,
        index: u64,
        classical_sig: Option<[u8; classical::CLASSICAL_SIG_LEN]>,
    ) -> Result<()> {
        let signature = core::mem::take(&mut ctx.accounts.sig_buffer.data);
        process_close(
            &mut ctx.accounts.vault_state,
            &ctx.accounts.vault,
            &ctx.accounts.destination.to_account_info(),
            &ctx.accounts.system_program,
            index,
            &signature,
            classical_sig.as_ref(),
            ctx.accounts.owner.as_ref(),
        )
    }

}


/// Shared spend path for `spend` and `spend_from_buffer`.
#[inline(never)]
fn process_spend<'info>(
    vault_state: &mut Account<'info, VaultState>,
    vault: &SystemAccount<'info>,
    destination: &AccountInfo<'info>,
    system_program: &Program<'info, System>,
    amount: u64,
    index: u64,
    signature: &[u8],
    classical_sig: Option<&[u8; classical::CLASSICAL_SIG_LEN]>,
    owner: Option<&Signer<'info>>,
) -> Result<()> {
        require!(amount > 0, VaultError::InvalidAmount);


        // 1. Ensure we still have unused signatures left
        //    Kullanilmamis imza hakki kaldigindan emin ol
        require!(
            vault_state.current_index < vault_state.max_signatures,
            VaultError::SignaturesExhausted
        );

        // 1b. The last leaf is reserved for `close`
        require!(
            index.checked_add(1).ok_or(VaultError::ArithmeticOverflow)? < vault_state.max_signatures,
            VaultError::LastIndexReservedForClose
        );

        // 2. Enforce exact stateful index match (prevents replay & out-of-order use)
        //    Tam indeks eslesmesini zorunlu kil (replay ve sira disi kullanimi engeller)
        require!(
            index == vault_state.current_index,
            VaultError::InvalidSignatureIndex
        );

        // 3. Ensure the signed message commits to this exact vault, destination, amount, and index
        //    Imzalanan mesajin tam olarak bu kasa, hedef, tutar ve indeksi bagladigini dogrula
        let expected_message = message::build_spend_message(
            &vault_state.key(),
            &destination.key(),
            amount,
            index,
        );
        // EN: The message is rebuilt on-chain (never taken from the client). It binds
        //     version, program id, cluster (genesis hash), action, vault, destination,
        //     amount and index (see message.rs).

        // 4a. Classical half of the hybrid (secp256k1 over the same message, or the
        //     owner's Ed25519 transaction signature), see classical.rs
        classical::authorize(vault_state, owner, &expected_message, classical_sig)?;

        // 4b. Verify the post-quantum stateful signature (pluggable module)
        //     Kuantum sonrasi durumlu imzayi dogrula (degistirilebilir modul)
        verifier::verify_pq_signature(
            verifier::PqPublicKey { root: &vault_state.public_key_root, seed: &vault_state.public_seed, depth: vault_state.depth },
            index,
            &expected_message,
            signature,
        )?;

        // 5. Check sufficient vault balance / Kasa bakiyesinin yeterli oldugunu kontrol et
        let vault_balance = vault.lamports();
        require!(vault_balance >= amount, VaultError::InsufficientVaultFunds);

        // 5b. Rent edge cases: never leave 0 < balance < rent-exempt minimum
        let rent = Rent::get()?;
        let remaining = vault_balance - amount;
        require!(
            remaining == 0 || remaining >= rent.minimum_balance(0),
            VaultError::VaultBelowRentExempt
        );
        let dest_after = destination.lamports().checked_add(amount).ok_or(VaultError::ArithmeticOverflow)?;
        require!(
            dest_after >= rent.minimum_balance(destination.data_len()),
            VaultError::DestinationBelowRentExempt
        );

        // 6. Transfer SOL from vault PDA to destination using PDA signer seeds
        //    PDA imzaci tohumlariyla `vault` hesabindan `destination` hesabina SOL aktar
        let vault_state_key = vault_state.key();
        let signer_seeds: &[&[&[u8]]] = &[&[
            VAULT_SEED,
            vault_state_key.as_ref(),
            &[vault_state.vault_bump],
        ]];

        let cpi_ctx = CpiContext::new_with_signer(
            system_program.key(),
            system_program::Transfer {
                from: vault.to_account_info(),
                to: destination.clone(),
            },
            signer_seeds,
        );
        system_program::transfer(cpi_ctx, amount)?;

        // 7. Advance on-chain signature state / Zincir ustundeki imza indeksini ilerlet
        vault_state.current_index = vault_state
            .current_index
            .checked_add(1)
            .ok_or(VaultError::ArithmeticOverflow)?;

        emit!(VaultSpent {
            vault_state: vault_state.key(),
            destination: destination.key(),
            amount,
            used_index: index,
            next_index: vault_state.current_index,
            remaining_balance: vault.lamports(),
        });

        Ok(())
    }

/// Shared close path for `close` and `close_from_buffer`.
#[inline(never)]
fn process_close<'info>(
    vault_state: &mut Account<'info, VaultState>,
    vault: &SystemAccount<'info>,
    destination: &AccountInfo<'info>,
    system_program: &Program<'info, System>,
    index: u64,
    signature: &[u8],
    classical_sig: Option<&[u8; classical::CLASSICAL_SIG_LEN]>,
    owner: Option<&Signer<'info>>,
) -> Result<()> {
    require!(
        vault_state.current_index < vault_state.max_signatures,
        VaultError::SignaturesExhausted
    );
    require!(index == vault_state.current_index, VaultError::InvalidSignatureIndex);

    let message = message::build_close_message(&vault_state.key(), &destination.key(), index);
    classical::authorize(vault_state, owner, &message, classical_sig)?;
    verifier::verify_pq_signature(
        verifier::PqPublicKey { root: &vault_state.public_key_root, seed: &vault_state.public_seed, depth: vault_state.depth },
        index,
        &message,
        signature,
    )?;

    let vault_balance = vault.lamports();
    if vault_balance > 0 {
        // Destination also receives VaultState rent on exit; check the CPI step alone.
        let dest_after = destination.lamports().checked_add(vault_balance).ok_or(VaultError::ArithmeticOverflow)?;
        require!(
            dest_after >= Rent::get()?.minimum_balance(destination.data_len()),
            VaultError::DestinationBelowRentExempt
        );
        let vault_state_key = vault_state.key();
        let signer_seeds: &[&[&[u8]]] = &[&[
            VAULT_SEED,
            vault_state_key.as_ref(),
            &[vault_state.vault_bump],
        ]];
        let cpi_ctx = CpiContext::new_with_signer(
            system_program.key(),
            system_program::Transfer {
                from: vault.to_account_info(),
                to: destination.clone(),
            },
            signer_seeds,
        );
        system_program::transfer(cpi_ctx, vault_balance)?;
    }

    // Burn the leaf (the account is closed on exit anyway).
    vault_state.current_index = index.checked_add(1).ok_or(VaultError::ArithmeticOverflow)?;

    emit!(VaultClosed {
        vault_state: vault_state.key(),
        destination: destination.key(),
        used_index: index,
        returned_lamports: vault_balance,
    });
    Ok(())
}

/// ============================================================================
/// Accounts / Hesap Yapilari
/// ============================================================================

/// Classical half of the hybrid authorization, chosen per vault at `initialize`.
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, InitSpace, Debug)]
pub enum ClassicalKind {
    /// 65-byte secp256k1 ECDSA signature over the canonical message (~25k CU, mirrors the Bitcoin demo).
    Secp256k1,
    /// The vault owner's Ed25519 key must sign the transaction (no extra bytes, no extra CU).
    Ed25519Owner,
}

#[account]
#[derive(InitSpace)]
pub struct VaultState {
    /// Owner public key used in PDA derivation / PDA turetiminde kullanilan sahip adresi
    pub owner: Pubkey,
    /// Post-quantum public key / Merkle root (32 bytes; can be extended to 48 bytes for larger PQ schemes)
    /// Kuantum sonrasi acik anahtar / Merkle koku (32 bayt; daha buyuk PQ semalari icin 48 bayt yapilabilir)
    pub public_key_root: [u8; 32],
    /// Per-key public seed for tweakable hashing (wots-v3 multi-target protection)
    pub public_seed: [u8; 32],
    /// Next expected one-time signature leaf index / Beklenen bir sonraki imza indeksi
    pub current_index: u64,
    /// Maximum total signatures supported by this key tree / Bu anahtar agacinin destekledigi maksimum imza sayisi
    pub max_signatures: u64,
    /// Merkle tree depth committed at initialize; max_signatures <= 2^depth and every
    /// signature's auth path must have exactly this many nodes.
    /// NOTE: added in layout v2 (devnet vaults created before this are incompatible).
    pub depth: u8,
    /// Classical half of the hybrid scheme: uncompressed secp256k1 public key (X||Y, 64 bytes).
    /// Every spend/close needs a valid secp256k1 signature from it AND a valid PQ signature.
    /// NOTE: added in layout v3 (earlier devnet vaults are incompatible).
    pub classical_pubkey: [u8; 64],
    /// Which classical scheme forms the second half of the hybrid (layout v4).
    /// Secp256k1: 65-byte signature over the canonical message checked against `classical_pubkey`.
    /// Ed25519Owner: `owner` must sign the spend/close transaction (`classical_pubkey` is all zero).
    pub classical_kind: ClassicalKind,
    /// PDA bump for VaultState / VaultState PDA bump degeri
    pub bump: u8,
    /// PDA bump for SOL Vault / SOL tutan Vault PDA bump degeri
    pub vault_bump: u8,
}

#[derive(Accounts)]
pub struct Initialize<'info> {
    /// Pays rent and fees (may differ from the owner).
    #[account(mut)]
    pub payer: Signer<'info>,

    /// Vault owner (PDA seed). Must sign so nobody can squat another owner's vault PDA.
    /// In Ed25519Owner mode this key is the classical half of every spend/close.
    pub owner: Signer<'info>,

    #[account(
        init,
        payer = payer,
        space = 8 + VaultState::INIT_SPACE,
        seeds = [VAULT_STATE_SEED, owner.key().as_ref()],
        bump
    )]
    pub vault_state: Account<'info, VaultState>,

    /// System account PDA that holds SOL for this vault
    /// Bu kasa adina SOL tutan sistem hesabi PDA'si
    #[account(
        mut,
        seeds = [VAULT_SEED, vault_state.key().as_ref()],
        bump
    )]
    pub vault: SystemAccount<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct Deposit<'info> {
    #[account(mut)]
    pub depositor: Signer<'info>,

    #[account(
        seeds = [VAULT_STATE_SEED, vault_state.owner.as_ref()],
        bump = vault_state.bump
    )]
    pub vault_state: Account<'info, VaultState>,

    #[account(
        mut,
        seeds = [VAULT_SEED, vault_state.key().as_ref()],
        bump = vault_state.vault_bump
    )]
    pub vault: SystemAccount<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct Spend<'info> {
    /// Relayer or owner paying Solana transaction fees.
    /// Note: Authorization comes from the PQ signature, not necessarily the Solana Ed25519 signer!
    /// Islem ucretini odeyen kisi (owner veya relayer). Yetkilendirme PQ imzasiyla yapilir.
    #[account(mut)]
    pub payer: Signer<'info>,

    #[account(
        mut,
        seeds = [VAULT_STATE_SEED, vault_state.owner.as_ref()],
        bump = vault_state.bump
    )]
    pub vault_state: Account<'info, VaultState>,

    #[account(
        mut,
        seeds = [VAULT_SEED, vault_state.key().as_ref()],
        bump = vault_state.vault_bump
    )]
    pub vault: SystemAccount<'info>,

    /// CHECK: Recipient of the SOL transfer; bound inside the signed canonical message.
    /// CHECK: SOL transferinin alicisi; imzalanan kanonik mesaja kriptografik olarak baglidir.
    #[account(
        mut,
        constraint = destination.key() != vault.key() @ VaultError::InvalidDestination,
        constraint = destination.key() != vault_state.key() @ VaultError::InvalidDestination
    )]
    pub destination: UncheckedAccount<'info>,

    /// Vault owner. Required signer when `classical_kind == Ed25519Owner`; omit otherwise.
    #[account(constraint = owner.key() == vault_state.owner @ VaultError::OwnerSignatureRequired)]
    pub owner: Option<Signer<'info>>,

    pub system_program: Program<'info, System>,
}

#[account]
#[derive(InitSpace)]
pub struct SigBuffer {
    pub authority: Pubkey,
    pub vault_state: Pubkey,
    pub bump: u8,
    #[max_len(2594)]
    pub data: Vec<u8>,
}

#[derive(Accounts)]
pub struct OpenSigBuffer<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    pub vault_state: Box<Account<'info, VaultState>>,
    #[account(
        init,
        payer = payer,
        space = 8 + SigBuffer::INIT_SPACE,
        seeds = [SIG_BUFFER_SEED, vault_state.key().as_ref(), payer.key().as_ref()],
        bump
    )]
    pub sig_buffer: Box<Account<'info, SigBuffer>>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct WriteSigBuffer<'info> {
    pub payer: Signer<'info>,
    #[account(
        mut,
        constraint = sig_buffer.authority == payer.key() @ VaultError::InvalidSignatureFormat,
        seeds = [SIG_BUFFER_SEED, sig_buffer.vault_state.as_ref(), payer.key().as_ref()],
        bump = sig_buffer.bump
    )]
    pub sig_buffer: Box<Account<'info, SigBuffer>>,
}

#[derive(Accounts)]
pub struct CloseSigBuffer<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(
        mut,
        close = payer,
        seeds = [SIG_BUFFER_SEED, sig_buffer.vault_state.as_ref(), payer.key().as_ref()],
        bump = sig_buffer.bump
    )]
    pub sig_buffer: Box<Account<'info, SigBuffer>>,
}

#[derive(Accounts)]
pub struct SpendFromBuffer<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,

    #[account(
        mut,
        seeds = [VAULT_STATE_SEED, vault_state.owner.as_ref()],
        bump = vault_state.bump
    )]
    pub vault_state: Box<Account<'info, VaultState>>,

    #[account(
        mut,
        seeds = [VAULT_SEED, vault_state.key().as_ref()],
        bump = vault_state.vault_bump
    )]
    pub vault: SystemAccount<'info>,

    /// CHECK: Recipient; bound inside the canonical message rebuilt on-chain.
    #[account(
        mut,
        constraint = destination.key() != vault.key() @ VaultError::InvalidDestination,
        constraint = destination.key() != vault_state.key() @ VaultError::InvalidDestination
    )]
    pub destination: UncheckedAccount<'info>,

    #[account(
        mut,
        close = payer,
        seeds = [SIG_BUFFER_SEED, vault_state.key().as_ref(), payer.key().as_ref()],
        bump = sig_buffer.bump
    )]
    pub sig_buffer: Box<Account<'info, SigBuffer>>,

    /// Vault owner. Required signer when `classical_kind == Ed25519Owner`; omit otherwise.
    #[account(constraint = owner.key() == vault_state.owner @ VaultError::OwnerSignatureRequired)]
    pub owner: Option<Signer<'info>>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct Close<'info> {
    /// Fee payer / relayer. Authorization comes from the PQ signature only.
    #[account(mut)]
    pub payer: Signer<'info>,

    #[account(
        mut,
        close = destination,
        seeds = [VAULT_STATE_SEED, vault_state.owner.as_ref()],
        bump = vault_state.bump
    )]
    pub vault_state: Box<Account<'info, VaultState>>,

    #[account(
        mut,
        seeds = [VAULT_SEED, vault_state.key().as_ref()],
        bump = vault_state.vault_bump
    )]
    pub vault: SystemAccount<'info>,

    /// CHECK: Recipient of all remaining funds; bound inside the signed CLOSE message.
    #[account(
        mut,
        constraint = destination.key() != vault.key() @ VaultError::InvalidDestination,
        constraint = destination.key() != vault_state.key() @ VaultError::InvalidDestination
    )]
    pub destination: UncheckedAccount<'info>,

    /// Vault owner. Required signer when `classical_kind == Ed25519Owner`; omit otherwise.
    #[account(constraint = owner.key() == vault_state.owner @ VaultError::OwnerSignatureRequired)]
    pub owner: Option<Signer<'info>>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct CloseFromBuffer<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,

    #[account(
        mut,
        close = destination,
        seeds = [VAULT_STATE_SEED, vault_state.owner.as_ref()],
        bump = vault_state.bump
    )]
    pub vault_state: Box<Account<'info, VaultState>>,

    #[account(
        mut,
        seeds = [VAULT_SEED, vault_state.key().as_ref()],
        bump = vault_state.vault_bump
    )]
    pub vault: SystemAccount<'info>,

    /// CHECK: Recipient of all remaining funds; bound inside the signed CLOSE message.
    #[account(
        mut,
        constraint = destination.key() != vault.key() @ VaultError::InvalidDestination,
        constraint = destination.key() != vault_state.key() @ VaultError::InvalidDestination
    )]
    pub destination: UncheckedAccount<'info>,

    #[account(
        mut,
        close = payer,
        seeds = [SIG_BUFFER_SEED, vault_state.key().as_ref(), payer.key().as_ref()],
        bump = sig_buffer.bump
    )]
    pub sig_buffer: Box<Account<'info, SigBuffer>>,

    /// Vault owner. Required signer when `classical_kind == Ed25519Owner`; omit otherwise.
    #[account(constraint = owner.key() == vault_state.owner @ VaultError::OwnerSignatureRequired)]
    pub owner: Option<Signer<'info>>,

    pub system_program: Program<'info, System>,
}

/// ============================================================================
/// Events / Olaylar
/// ============================================================================

#[event]
pub struct VaultInitialized {
    pub vault_state: Pubkey,
    pub vault: Pubkey,
    pub owner: Pubkey,
    pub public_key_root: [u8; 32],
    pub public_seed: [u8; 32],
    pub depth: u8,
    pub classical_kind: ClassicalKind,
    pub classical_pubkey: [u8; 64],
    pub max_signatures: u64,
}

#[event]
pub struct VaultDeposited {
    pub vault_state: Pubkey,
    pub vault: Pubkey,
    pub depositor: Pubkey,
    pub amount: u64,
    pub new_balance: u64,
}

#[event]
pub struct VaultSpent {
    pub vault_state: Pubkey,
    pub destination: Pubkey,
    pub amount: u64,
    pub used_index: u64,
    pub next_index: u64,
    pub remaining_balance: u64,
}

#[event]
pub struct VaultClosed {
    pub vault_state: Pubkey,
    pub destination: Pubkey,
    pub used_index: u64,
    pub returned_lamports: u64,
}

/// ============================================================================
/// Custom Errors / Ozel Hata Kodlari
/// ============================================================================

#[error_code]
pub enum VaultError {
    #[msg("max_signatures must be greater than zero / max_signatures sifirdan buyuk olmalidir")]
    InvalidMaxSignatures,

    #[msg("Transfer amount must be greater than zero / Transfer tutari sifirdan buyuk olmalidir")]
    InvalidAmount,

    #[msg("All post-quantum signatures for this vault have been exhausted / Bu kasa icin tum PQ imzalar tukendi")]
    SignaturesExhausted,

    #[msg("Provided signature index does not match on-chain current_index / Verilen imza indeksi zincirdeki current_index ile eslesmiyor")]
    InvalidSignatureIndex,

    #[msg("Signed message does not match canonical spend parameters / Imzalanan mesaj harcama parametreleriyle eslesmiyor")]
    MessageMismatch,

    #[msg("Malformed post-quantum signature bytes / Gecersiz kuantum sonrasi imza formati")]
    InvalidSignatureFormat,

    #[msg("Post-quantum signature verification failed / Kuantum sonrasi imza dogrulamasi basarisiz")]
    InvalidSignature,

    #[msg("Vault PDA does not hold enough SOL for this spend / Vault PDA bakiyesi bu harcama icin yetersiz")]
    InsufficientVaultFunds,

    #[msg("Arithmetic overflow while incrementing current_index / current_index artirilirken tasim hatasi olustu")]
    ArithmeticOverflow,

    #[msg("The last signature index is reserved for the PQ-authorized close / Son imza indeksi kapatma icin ayrilmistir")]
    LastIndexReservedForClose,

    #[msg("Destination must not be the vault or vault_state account / Hedef, vault veya vault_state olamaz")]
    InvalidDestination,

    #[msg("Vault balance would end between 0 and the rent-exempt minimum / Kasa bakiyesi 0 ile kira muafiyeti minimumu arasinda kalamaz")]
    VaultBelowRentExempt,

    #[msg("Destination would not be rent-exempt after the transfer; send more SOL / Hedef hesap transfer sonrasi kira muafiyetine ulasmiyor")]
    DestinationBelowRentExempt,

    #[msg("Merkle tree depth must be between 1 and the verifier maximum / Merkle agac derinligi gecersiz")]
    InvalidTreeDepth,

    #[msg("max_signatures exceeds the 2^depth leaves of the tree / max_signatures agacin 2^depth yaprak sayisini asiyor")]
    MaxSignaturesExceedsTree,

    #[msg("Classical (secp256k1) signature is invalid for this message / Klasik (secp256k1) imza gecersiz")]
    InvalidClassicalSignature,

    #[msg("Classical public key must be a non-zero 64-byte secp256k1 key (Secp256k1) or all zero (Ed25519Owner) / Klasik acik anahtar gecersiz")]
    InvalidClassicalKey,

    #[msg("Ed25519Owner vault: the vault owner must sign this transaction / Kasa sahibi bu islemi imzalamali")]
    OwnerSignatureRequired,

    #[msg("Ed25519Owner vault: no secp256k1 signature expected / Bu kasa secp256k1 imzasi beklemiyor")]
    UnexpectedClassicalSignature,
}
