/**
 * @file ts_common.hpp
 * @brief tsmerge 全体で共有する基本定数、パケット構造体、インデックスおよび計画データ型の定義
 * @author Suuri Repertory (Author Hash: dff57054de7c)
 * @copyright Copyright (c) 2026 Suuri Repertory
 * @license MIT License (SPDX-License-Identifier: MIT)
 */

#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace tsmerge {

/// プログラム名
constexpr const char* APP_NAME = "tsmerge";
/// プログラムのセマンティックバージョン
constexpr const char* APP_VERSION = "0.1.7";
/// 単体ファイルPSIインデックスJSONのフォーマットバージョン（プログラムバージョンと独立管理）
constexpr const char* INDEX_JSON_FORMAT_VERSION = "0.1.2";
/// マージ計画・復元情報JSONのフォーマットバージョン（プログラムバージョンと独立管理）
constexpr const char* MERGE_JSON_FORMAT_VERSION = "0.1.0";

/// MPEG-2 TS 1パケットの固定バイト長
constexpr size_t TS_PACKET_SIZE = 188;
/// MPEG-2 TS 同期バイト (0x47)
constexpr uint8_t TS_SYNC_BYTE = 0x47;
/// PAT (Program Association Table) の固定PID
constexpr uint16_t PID_PAT = 0x0000;
/// ヌルパケットの固定PID
constexpr uint16_t PID_NULL = 0x1FFF;

/// 一括I/Oバッファのパケット数 (188 * 356928 = 67,102,464 bytes ≒ 64MB)
constexpr size_t IO_BUFFER_PACKETS = 356928;
/// 一括I/Oバッファのバイトサイズ
constexpr size_t IO_BUFFER_BYTES = TS_PACKET_SIZE * IO_BUFFER_PACKETS;

/// TSファイル先頭からの0始まりパケット番号を表す型
using PacketIndex = uint64_t;
/// 188バイトのTSパケット生データ配列
using TsPacket = std::array<uint8_t, TS_PACKET_SIZE>;

/**
 * @brief 長時間処理の進行度を一定パーセント刻みで標準出力へ通知する軽量ヘルパー
 */
class ProgressReporter {
public:
    /**
     * @brief コンストラクタ
     * @param[in] label        表示する処理工程ラベル
     * @param[in] total        処理対象の総量（パケット数またはバイト数）
     * @param[in] step_percent 通知間隔（%）。0以下の場合は出力を無効化する
     */
    ProgressReporter(std::string label, uint64_t total, int step_percent)
        : label_(std::move(label)), total_(total), step_(step_percent) {}

    /**
     * @brief 現在の処理進捗を更新し、指定パーセント刻みに達していればメッセージを出力する
     * @param[in] current 現在の処理済み量
     */
    inline void update(uint64_t current) {
        if (step_ <= 0 || total_ == 0) return;
        uint64_t pct = (current >= total_) ? 100ULL : ((current * 100ULL) / total_);
        int bucket = static_cast<int>(pct / static_cast<uint64_t>(step_)) * step_;
        if (bucket > 100) bucket = 100;
        if (bucket > last_reported_bucket_) {
            last_reported_bucket_ = bucket;
            std::cout << "    " << label_ << ": " << bucket << "% ("
                      << current << " / " << total_ << ")\n";
        }
    }

private:
    std::string label_;
    uint64_t total_ = 0;
    int step_ = 0;
    int last_reported_bucket_ = 0;
};

/**
 * @brief MPEG-2 TS パケットの4バイト基本ヘッダ解析結果
 */
struct PacketHeader {
    uint8_t sync_byte = 0;               ///< 同期バイト (正常時は 0x47)
    bool transport_error = false;        ///< トランスポートエラーインジケータ
    bool payload_unit_start = false;     ///< ペイロードユニットスタートインジケータ
    bool transport_priority = false;     ///< トランスポートプライオリティ
    uint16_t pid = 0x1FFF;               ///< 13ビットPID
    uint8_t scrambling_control = 0;      ///< スクランブル制御フラグ
    uint8_t adaptation_field_control = 0;///< アダプテーションフィールド制御 (2bit)
    uint8_t continuity_counter = 0;      ///< 連続性指標 CC (4bit: 0..15)

    /**
     * @brief 188バイトパケットから基本ヘッダを解析して返す
     * @param[in] pkt 解析対象のTSパケット
     * @return PacketHeader 解析されたヘッダ構造体
     */
    static inline PacketHeader parse(const TsPacket& pkt) {
        PacketHeader h;
        h.sync_byte = pkt.at(0);
        h.transport_error = (pkt.at(1) & 0x80) != 0;
        h.payload_unit_start = (pkt.at(1) & 0x40) != 0;
        h.transport_priority = (pkt.at(1) & 0x20) != 0;
        h.pid = static_cast<uint16_t>(
            ((pkt.at(1) & 0x1F) << 8) | pkt.at(2));
        h.scrambling_control = (pkt.at(3) >> 6) & 0x03;
        h.adaptation_field_control = (pkt.at(3) >> 4) & 0x03;
        h.continuity_counter = pkt.at(3) & 0x0F;
        return h;
    }

    /**
     * @brief アダプテーションフィールドが存在するかを判定する
     * @return true アダプテーションフィールドあり
     * @return false なし
     */
    inline bool has_adaptation() const noexcept {
        return (adaptation_field_control & 0x02) != 0;
    }

    /**
     * @brief ペイロードが存在するかを判定する
     * @return true ペイロードあり
     * @return false なし
     */
    inline bool has_payload() const noexcept {
        return (adaptation_field_control & 0x01) != 0;
    }
};

/**
 * @brief TSパケットのアダプテーションフィールドから27MHz精度のPCR値を抽出する
 * @param[in] pkt 抽出対象のTSパケット
 * @return std::optional<uint64_t> PCRが存在する場合は (base * 300 + ext)、存在しない場合は std::nullopt
 */
inline std::optional<uint64_t> extract_pcr(const TsPacket& pkt) {
    const auto h = PacketHeader::parse(pkt);
    if (!h.has_adaptation()) return std::nullopt;
    uint8_t af_len = pkt.at(4);
    if (af_len < 7) return std::nullopt;
    if ((pkt.at(5) & 0x10) == 0) return std::nullopt;

    uint64_t base = (static_cast<uint64_t>(pkt.at(6)) << 25) |
                    (static_cast<uint64_t>(pkt.at(7)) << 17) |
                    (static_cast<uint64_t>(pkt.at(8)) << 9)  |
                    (static_cast<uint64_t>(pkt.at(9)) << 1)  |
                    (static_cast<uint64_t>(pkt.at(10)) >> 7);
    uint64_t ext = ((static_cast<uint64_t>(pkt.at(10)) & 0x01) << 8) |
                    static_cast<uint64_t>(pkt.at(11));
    return base * 300ULL + ext;
}

// === ts_common.hpp (後半: namespace tsmerge 内の続き) ===

/**
 * @brief 実行バイナリ自身のパス・更新日時・ビルド時刻などの監査メタデータ
 */
struct ExecutableInfo {
    std::filesystem::path exe_path;   ///< 実行ファイル自身の正規化パス
    std::string last_write_time_iso;  ///< 実行ファイルの最終更新日時 (ISO-8601ローカル時刻)
    int64_t last_write_epoch_sec = 0; ///< 実行ファイルの最終更新日時 (UNIXエポック秒)
    std::string build_timestamp;      ///< コンパイル日時 (__DATE__ __TIME__)
};

/**
 * @brief 1個のPSI（PAT/PMT）パケットの出現位置とメタ情報
 */
struct PsiPacketOccurrence {
    PacketIndex packet_index = 0;   ///< ファイル先頭からのパケット番号
    uint8_t version_number = 0;     ///< セクションの version_number (0..31)
    uint8_t continuity_counter = 0; ///< 元の continuity_counter (0..15)
    uint8_t sub_index = 0;          ///< 複数パケット連結PSIの何パケット目か (0-based)
};

/**
 * @brief 同一バージョンのPSIセクションが有効な区間とテンプレートパケット群
 */
struct PsiBlock {
    uint8_t version_number = 0;             ///< セクションの version_number
    PacketIndex start_packet = 0;           ///< ブロック開始パケット番号（包含）
    PacketIndex end_packet = 0;             ///< ブロック終了パケット番号（排他）
    std::vector<TsPacket> template_packets; ///< 1〜NパケットからなるPSIの塊
};

/**
 * @brief TSファイル内のPSI（PAT/PMT）妥当性検証結果のサマリー
 */
struct ValiditySummary {
    bool checked = false;             ///< 検証が実施されたか
    bool valid = false;               ///< 総合的に正常と判定されたか
    uint64_t pat_count = 0;           ///< 検出されたPATパケット数
    uint64_t pmt_count = 0;           ///< 検出された対象PMTパケット数
    uint64_t crc_errors = 0;          ///< CRC32エラー検出回数
    uint64_t cc_discontinuities = 0;  ///< Continuity Counter 不連続回数
    std::string message;              ///< 判定結果の要約メッセージ
};

/**
 * @brief 単一TSファイルの1パス解析によって構築されるPSIインデックス情報
 */
struct FilePsiIndex {
    std::filesystem::path filepath;            ///< 解析対象のTSファイルパス
    PacketIndex total_packets = 0;             ///< 総パケット数
    std::filesystem::file_time_type source_mtime{}; ///< 元TSファイルの最終更新日時
    bool has_pmt = false;                      ///< 有効なPMTが検出されたか
    uint16_t pmt_pid = 0xFFFF;                 ///< 採用された本編PMTのPID (未検出時は 0xFFFF)
    uint16_t service_id = 0xFFFF;              ///< 採用されたサービスID (未検出時は 0xFFFF)
    std::optional<uint64_t> first_pcr;         ///< ファイル内で最初に検出されたPCR値
    uint64_t content_fingerprint = 0;          ///< 内容サンプリングによる64bit FNV-1aハッシュ
    ValiditySummary validity;                  ///< ファイル単体のPSI妥当性サマリー

    std::vector<PsiPacketOccurrence> pat_occurrences; ///< 全PATパケット出現リスト
    std::vector<PsiPacketOccurrence> pmt_occurrences; ///< 全対象PMTパケット出現リスト
    std::vector<PsiBlock> pat_blocks;                 ///< PATバージョン区間ブロックリスト
    std::vector<PsiBlock> pmt_blocks;                 ///< PMTバージョン区間ブロックリスト
    uint16_t pcr_pid = 0xFFFF;                        ///< 検出されたPCRパケットのPID (未検出時は 0xFFFF)
    std::vector<std::pair<PacketIndex, uint64_t>> pcr_anchors; ///< 1パス走査で収集された (パケット番号, 27MHz PCR値) リスト

};

/**
 * @brief マージ出力における各連続セグメントのデータ供給元種別
 */
enum class MergeSource : uint8_t {
    BothMatched = 0, ///< 双方の入力ファイルでパケット内容が一致する共通区間
    File1Only   = 1, ///< 入力ファイル1のみから採用する区間
    File2Only   = 2  ///< 入力ファイル2のみから採用する区間
};

/**
 * @brief マージ出力TSを構成する1つの連続パケット区間（セグメント）
 */
struct MergeSegment {
    MergeSource source = MergeSource::BothMatched; ///< データ供給元
    PacketIndex out_start = 0;                     ///< マージ後TSにおける開始パケット番号
    PacketIndex in1_start = 0;                     ///< 入力ファイル1における対応開始パケット番号
    PacketIndex in2_start = 0;                     ///< 入力ファイル2における対応開始パケット番号
    PacketIndex length = 0;                        ///< セグメントのパケット長
    bool is_forced = false;                        ///< 順序一意特定不能により強制マージで配置されたか
    std::string reason;                            ///< 強制マージ時の適用ルール名（is_forced==false時は空文字）
};

/**
 * @brief 強制マージ（Forced Merge）が適用された区間の監査記録
 */
struct ForcedMergeRecord {
    size_t segment_index = 0;   ///< 対応する最初のセグメント番号
    PacketIndex out_start = 0;  ///< マージ後TSにおける開始パケット番号
    PacketIndex length = 0;     ///< 強制マージ区間の合計パケット長
    std::string chosen_order;   ///< 採用された配置順序 ("file1_then_file2" 等)
    std::string decision_rule;  ///< 適用された決定論的ルール名
    std::string detail;         ///< ルール判定の根拠数値詳細
};

/**
 * @brief 2つのTSファイルの比較結果およびマージ・復元計画全体
 */
struct MergePlan {
    ExecutableInfo generator_exe;              ///< 生成に使用した実行ファイル情報
    std::filesystem::path file1_path;          ///< 入力ファイル1のパス
    std::filesystem::path file2_path;          ///< 入力ファイル2のパス
    std::filesystem::path index1_json_path;    ///< 入力ファイル1の外部インデックスJSONパス
    std::filesystem::path index2_json_path;    ///< 入力ファイル2の外部インデックスJSONパス
    std::filesystem::path merged_path;         ///< 出力マージTSファイルのパス
    std::filesystem::path json_info_path;      ///< 出力マージ計画JSONファイルのパス

    uint16_t target_service_id = 0;            ///< 対象サービスID
    bool used_forced_merge = false;            ///< 1箇所以上で強制マージが発動したか
    bool dropped_unaligned_tail = false;       ///< --guard-tail により末尾の非整列テールを片側のみにしたか
    std::string priority_winner;               ///< 強制マージ時の優先ファイル ("file1" または "file2")
    std::string priority_reason;               ///< 優先順位決定の根拠説明

    FilePsiIndex psi1;                         ///< 入力ファイル1のPSIインデックス（外部JSONからロード/保存）
    FilePsiIndex psi2;                         ///< 入力ファイル2のPSIインデックス（外部JSONからロード/保存）

    PacketIndex merged_total_packets = 0;      ///< マージ後TSの総パケット数
    int last_packet_source_file = 1;           ///< 最終パケットの供給元ファイル番号 (1 または 2)

    std::vector<MergeSegment> segments;               ///< マージ構成セグメント一覧
    std::vector<ForcedMergeRecord> forced_records;    ///< 強制マージ発生箇所の監査記録一覧
};

/**
 * @brief コマンドライン引数から解析されたアプリケーション実行設定
 */
struct AppConfig {
    ExecutableInfo exe_info;               ///< 実行ファイル自身のメタ情報
    std::filesystem::path file1;           ///< 入力TSファイル1（--prescan時は単一対象ファイル）
    std::filesystem::path file2;           ///< 入力TSファイル2
    std::filesystem::path index1_json;     ///< ファイル1用インデックスJSONパス（空なら自動決定）
    std::filesystem::path index2_json;     ///< ファイル2用インデックスJSONパス（空なら自動決定）
    std::filesystem::path out_merged;      ///< 出力マージTSファイルパス
    std::filesystem::path out_json;        ///< 出力/入力マージ計画JSONパス
    std::filesystem::path temp_dir;        ///< 一時リストアファイル用ディレクトリ（空なら出力先と同じ）
    std::filesystem::path restore1_path;   ///< リストア1の出力パス
    std::filesystem::path restore2_path;   ///< リストア2の出力パス

    std::optional<uint16_t> service_id;    ///< 明示指定された対象サービスID
    int progress_step_percent = 20;        ///< 進捗表示間隔（%）。デフォルト20%、0指定で非表示
    bool prescan_mode = false;             ///< --prescan: 単体ファイルのインデックスJSONのみ生成
    bool plan_only_mode = false;           ///< --plan-only: [1/5]〜[3/5]のマッチングとJSON計画出力のみ実行
    bool resume_from_json = false;         ///< --resume-from-json: 既存計画JSONから[4/5]以降を再開
    bool restore_only_mode = false;        ///< --restore-only: 既存マージTSとJSONから[5/5]のみ実行
    bool recheck_validity = false;         ///< --recheck-validity: 書き出し後に物理再読込でPSI検証
    bool keep_temp = false;                ///< --keep-temp: --temp-dir 使用時に一時ファイルを削除しない
    bool guard_tail = false;               ///< --guard-tail: 巨大な非整列末尾を片側のみ採用する安全モード
    double max_unaligned_ratio = 0.30;     ///< --guard-tail 発動の非整列割合しきい値
    bool run_restore = true;               ///< [5/5] のリストア処理を実行するか
    bool run_verify = true;                ///< リストア後のバイナリ比較検証を実行するか
    bool run_tsdropchk = false;            ///< 外部の tsDropChkx64.exe を実行するか
    std::filesystem::path tsdropchk_exe = "tsDropChkx64.exe"; ///< 外部ドロップチェッカーの実行パス
    bool overwrite = false;                ///< -f, --overwrite: 既存出力ファイルの上書きを許可する
    bool ignore_dir = false;               ///< --ignore-dir: JSON内パスのディレクトリ部を無視し同名ファイルで解決する
    bool allow_same_file = false;          ///< --allow-same-file: 同一ファイル同士のマージ時に確認プロンプトをスキップ
    bool restore_orig_name = false;        ///< --restore-orig-name: 復元時に元のファイル名を使用する
};

/**
 * @brief filesystem::path を現在のコンソール出力コードページに適した文字列へ安全に変換する
 * @param[in] p 変換対象のパス
 * @return std::string コンソール出力用エンコード済みパス文字列
 */
inline std::string path_str(const std::filesystem::path& p) {
#ifdef _WIN32
    const std::wstring& ws = p.native();
    if (ws.empty()) return {};
    UINT cp = GetConsoleOutputCP();
    if (cp == 0) cp = CP_ACP;
    int len = WideCharToMultiByte(cp, 0, ws.data(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return p.string();
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(cp, 0, ws.data(), static_cast<int>(ws.size()), out.data(), len, nullptr, nullptr);
    return out;
#else
    auto u8 = p.u8string();
    return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
#endif
}

} // namespace tsmerge
