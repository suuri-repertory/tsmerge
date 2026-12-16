/**
 * @file ts_fast_io.hpp
 * @brief 64MB一括バッファリングによる高速TSパケット読み書き、バイナリ比較、ファイル属性操作
 * @author Suuri Repertory (Author Hash: dff57054de7c)
 * @copyright Copyright (c) 2026 Suuri Repertory
 * @license MIT License (SPDX-License-Identifier: MIT)
 */

#pragma once

#include "ts_common.hpp"
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace tsmerge {

/**
 * @brief 64MB大容量メモリバッファを用いてTSパケット単位の高速ランダム・シーケンシャル読込を行うクラス
 */
class FastTsReader {
public:
    FastTsReader() = default;
    ~FastTsReader();
    FastTsReader(const FastTsReader&) = delete;
    FastTsReader& operator=(const FastTsReader&) = delete;

    /**
     * @brief 指定パスのTSファイルをバイナリモードで開き、初期バッファを読み込む
     * @param[in] path 読み込むTSファイルのパス
     * @return true  オープンおよび初期バッファ読込に成功した場合
     * @return false ファイルが存在しない、サイズ不足、またはオープン失敗の場合
     */
    bool open(const std::filesystem::path& path);

    /**
     * @brief ファイルを閉じ、内部バッファメモリを解放する
     */
    void close();

    /**
     * @brief ファイル全体の総パケット数を取得する
     * @return PacketIndex 総パケット数
     */
    PacketIndex total_packets() const noexcept { return total_packets_; }

    /**
     * @brief 現在の読み取りカーソル位置（パケット番号）を取得する
     * @return PacketIndex 現在のパケット番号
     */
    PacketIndex current_packet_index() const noexcept { return current_pkt_idx_; }

    /**
     * @brief 指定パケット番号へカーソルを移動する（バッファ範囲内であればディスクシークを行わない）
     * @param[in] pkt_idx 移動先の0始まりパケット番号
     * @return true  移動成功
     * @return false 範囲外またはバッファ再充填失敗
     */
    bool seek_packet(PacketIndex pkt_idx);

    /**
     * @brief 現在位置のパケットをカーソルを進めずに参照する
     * @return const TsPacket* パケットデータへのポインタ（終端到達時は nullptr）
     */
    const TsPacket* peek_packet();

    /**
     * @brief 読み取りカーソルを指定パケット数だけ前進させる
     * @param[in] count 前進させるパケット数（デフォルト: 1）
     * @return true  前進成功
     * @return false ファイル終端を超える場合
     */
    bool advance(PacketIndex count = 1);

    /**
     * @brief 現在位置のパケットを取得し、カーソルを1パケット進める
     * @return const TsPacket* パケットデータへのポインタ（終端到達時は nullptr）
     */
    const TsPacket* read_next_packet();

private:
    /**
     * @brief 指定パケット番号を先頭としてディスクから最大64MB分を内部バッファへ一括読込する
     * @param[in] start_pkt_idx 読込開始パケット番号
     * @return true  1パケット以上の読込に成功した場合
     * @return false 終端到達またはI/Oエラー
     */
    bool fill_buffer(PacketIndex start_pkt_idx);

    std::ifstream ifs_;
    PacketIndex total_packets_ = 0;
    PacketIndex buf_start_pkt_ = 0;
    PacketIndex buf_pkt_count_ = 0;
    PacketIndex current_pkt_idx_ = 0;
    std::vector<TsPacket> buffer_;
};

/**
 * @brief 64MB大容量メモリバッファを用いてTSパケットの高速一括書込を行うクラス
 */
class FastTsWriter {
public:
    FastTsWriter() = default;
    ~FastTsWriter();
    FastTsWriter(const FastTsWriter&) = delete;
    FastTsWriter& operator=(const FastTsWriter&) = delete;

    /**
     * @brief 指定パスの出力TSファイルを新規作成・上書きモードで開く
     * @param[in] path 出力先TSファイルのパス
     * @return true  オープン成功
     * @return false オープン失敗
     */
    bool open(const std::filesystem::path& path);

    /**
     * @brief 1パケットを出力バッファへ追加する（バッファ満杯時は自動的にディスクへフラッシュ）
     * @param[in] pkt 書き込む188バイトTSパケット
     * @return true  書込成功
     * @return false ディスクフル等のI/Oエラー
     */
    bool write_packet(const TsPacket& pkt);

    /**
     * @brief 内部バッファに溜まっている未書込パケットをすべてディスクへ書き出す
     * @return true  フラッシュ成功
     * @return false I/Oエラー
     */
    bool flush();

    /**
     * @brief 残余バッファをフラッシュしてファイルを閉じ、バッファメモリを解放する
     */
    void close();

    /**
     * @brief これまでに書き込んだ累計パケット数を取得する
     * @return PacketIndex 累計書込パケット数
     */
    PacketIndex written_packets() const noexcept { return written_packets_; }

private:
    std::ofstream ofs_;
    PacketIndex written_packets_ = 0;
    size_t buf_used_pkts_ = 0;
    std::vector<TsPacket> buffer_;
};

/**
 * @brief 2つのファイルの高速バイナリ比較結果
 */
struct BinaryCompareResult {
    bool identical = false;                        ///< サイズ・全バイトともに完全一致したか
    uint64_t file1_bytes = 0;                      ///< ファイル1のバイトサイズ
    uint64_t file2_bytes = 0;                      ///< ファイル2のバイトサイズ
    uint64_t diff_count = 0;                       ///< 検出された不一致バイト数（上限打ち切りあり）
    std::optional<uint64_t> first_diff_offset;     ///< 最初の不一致バイト位置
    std::optional<PacketIndex> first_diff_packet;  ///< 最初の不一致パケット番号
};

/**
 * @brief 2つのファイルを64MBブロック単位で高速バイナリ比較する
 * @param[in] path1            比較対象ファイル1のパス
 * @param[in] path2            比較対象ファイル2のパス
 * @param[in] progress_step    進捗表示間隔（%）。0で非表示
 * @param[in] progress_label   進捗表示用ラベル
 * @param[in] max_report_diffs 差分カウントを打ち切る上限バイト数
 * @return BinaryCompareResult 比較結果
 */
BinaryCompareResult fast_binary_compare(
    const std::filesystem::path& path1,
    const std::filesystem::path& path2,
    int progress_step = 0,
    const std::string& progress_label = "Comparing",
    uint64_t max_report_diffs = 10);

/**
 * @brief コピー元ファイルの最終更新日時（last_write_time）をコピー先ファイルへ設定する
 * @param[in] src_file 更新日時の取得元ファイルパス
 * @param[in] dst_file 更新日時の設定先ファイルパス
 * @return true  日時の引き継ぎに成功した場合
 * @return false 取得または設定に失敗した場合
 */
bool copy_last_write_time(
    const std::filesystem::path& src_file,
    const std::filesystem::path& dst_file);

/**
 * @brief 実行ファイル自身のパス・最終更新日時・コンパイル日時を収集する
 * @param[in] argv0 main関数の argv[0]
 * @return ExecutableInfo 収集された実行バイナリ情報
 */
ExecutableInfo collect_executable_info(const std::filesystem::path& argv0);

} // namespace tsmerge
