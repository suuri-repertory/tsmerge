/**
 * @file ts_psi_index.hpp
 * @brief MPEG-2 TS の PAT/PMT 単一パス解析、マルチパケットPSIセクション再構成、CRC32検証
 * @author Suuri Repertory (Author Hash: dff57054de7c)
 * @copyright Copyright (c) 2026 Suuri Repertory
 * @license MIT License (SPDX-License-Identifier: MIT)
 */

#pragma once

#include "ts_common.hpp"
#include <optional>
#include <string>
#include <vector>

namespace tsmerge {

/**
 * @brief MPEG-2 システム規格準拠の CRC-32 (多項式 0x04C11DB7) を計算する
 * @param[in] data 計算対象バイト列の先頭ポインタ
 * @param[in] len  計算対象バイト数
 * @return uint32_t 計算されたCRC32値（CRCフィールドを含む正常セクションの場合は0）
 */
uint32_t calc_mpeg2_crc32(const uint8_t* data, size_t len) noexcept;

/**
 * @brief 単一パス走査で 1〜Nパケット連結型の PAT/PMT 出現情報・CC・ブロック構造を抽出する
 * @param[in]  filepath          解析対象TSファイルのパス
 * @param[in]  target_service_id 優先対象とするサービスID（未指定時は実パケット最多のサービスを自動選択）
 * @param[out] out_index         構築されたPSIインデックス情報
 * @param[in]  progress_step     進捗表示間隔（%）。0で非表示
 * @param[in]  progress_label    進捗表示ラベル
 * @return true  解析成功
 * @return false ファイルオープン失敗
 */
bool build_file_psi_index(
    const std::filesystem::path& filepath,
    std::optional<uint16_t> target_service_id,
    FilePsiIndex& out_index,
    int progress_step = 0,
    const std::string& progress_label = "Indexing");

/**
 * @brief 指定パケット番号が属する PSI バージョンブロックを二分探索で取得する
 * @param[in] blocks  ブロックリスト（開始パケット昇順）
 * @param[in] pkt_idx 検索対象のパケット番号
 * @return const PsiBlock* 該当するブロックへのポインタ（リストが空の場合は nullptr）
 */
const PsiBlock* find_psi_block_at(
    const std::vector<PsiBlock>& blocks,
    PacketIndex pkt_idx) noexcept;

/**
 * @brief 記録済みのPSI出現リストから指定パケット番号のメタ情報（元のCC・sub_index等）を二分探索する
 * @param[in] occs    出現リスト（パケット番号昇順）
 * @param[in] pkt_idx 検索対象のパケット番号
 * @return const PsiPacketOccurrence* 一致する出現情報へのポインタ（存在しない場合は nullptr）
 */
const PsiPacketOccurrence* find_recorded_psi_occ(
    const std::vector<PsiPacketOccurrence>& occs,
    PacketIndex pkt_idx) noexcept;

/**
 * @brief TSファイル全体の PAT/PMT 出現数・CRC32・Continuity Counter 連続性を検証する
 * @param[in] ts_path          検証対象TSファイルのパス
 * @param[in] expected_pmt_pid 検証対象とするPMTのPID（PMT不在モード時は 0xFFFF）
 * @return ValiditySummary 妥当性検証結果サマリー
 */
ValiditySummary verify_ts_psi_validity(
    const std::filesystem::path& ts_path,
    uint16_t expected_pmt_pid);

} // namespace tsmerge
