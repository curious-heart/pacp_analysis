from contextlib import closing
import datetime
from datetime import timedelta
import sys
import os
import argparse
from struct import Struct
from ring_link.ring_link import count_round_number, gen_round_range, in_round_range, round_add, round_sub
from tshark_capture import read_packets

g_version = '1.01.00'
g_app_name = os.path.basename(__file__).split('.')[0]

"""
assumption: sniff time is in ascendant order.
"""

g_pacp_file_opt_key = 'pacp_file'

g_output_file_opt_key = 'output_file'
g_def_output_file_name = "data_statistics.txt" 

g_expect_start_ts_key = 'start_ts'
g_def_expect_start_ts = -1
g_start_ts_find_time_int_key = 'start_ts_find_time_int'
g_def_start_ts_find_time_int = 10 #sec
g_start_ts_find_ts_int_key = 'start_ts_find_ts_int'
g_def_start_ts_find_ts_int = 10 # #
g_ts_overload_period_key = 'ts_overload_p_s'
g_def_ts_overload_period_s = -1
g_discarded_pkt_rec_file_opt_key = 'discarded_pkt_file'
g_def_discarded_pkt_rec_file_name = "discarded_pkts.txt"
g_max_ts_key = 'max_ts_key'
g_def_max_ts = 65535

g_dup_pkt_rec_file_opt_key = 'dup_pkt_file'
g_def_dup_pkt_rec_file_name = "duplicate_pkts.txt"

g_min_valid_pkt_len_key = 'min_valid_pkt_len'
g_def_min_valid_pkt_len = 58

g_expand_output_log_dgs_key = 'expand_lost_pkts'

g_display_from_1st_pkt_key = "display_from_1st_pkt"

g_flush_cnt_key = 'flush_cnt'
g_def_flush_cnt = 100 * 15

parser = argparse.ArgumentParser(prog = g_app_name)
parser.add_argument(g_pacp_file_opt_key, default = "", help = "pacp file name")
parser.add_argument('-o', '--' + g_output_file_opt_key, default = g_def_output_file_name, 
        help = "output file name. default as {}".format(g_def_output_file_name))
parser.add_argument('--' + g_expect_start_ts_key, default = g_def_expect_start_ts, type = int,
        help = "expected start ts. if not assigned, use the the 'round-minimum' ts before the 1st sniffed pkt.")
parser.add_argument('--' + g_start_ts_find_time_int_key, default = g_def_start_ts_find_time_int, type = float,
        help = "time interval in seconds. used to find the the 'round-minimum' ts before the 1st sniffed pkt."
               "only valid if --{} is not assigned.".format(g_expect_start_ts_key))
parser.add_argument('--' + g_start_ts_find_ts_int_key, default = g_def_start_ts_find_ts_int, type = int,
        help = "timestamp interval. used to find the the 'round-minimum' ts before the 1st sniffed pkt."
               "only valid if --{} is not assigned.".format(g_expect_start_ts_key))
parser.add_argument('--' + g_ts_overload_period_key, default = g_def_ts_overload_period_s, type = float,
        help = "a time duration in seconds, in which we think all timestamp are not overload. "
           "if it is less than 0, all ts are taken as not overload. default as {}.".format(g_def_ts_overload_period_s))
parser.add_argument('--' + g_discarded_pkt_rec_file_opt_key, default = g_def_discarded_pkt_rec_file_name,
        help = "file to record discared pkt(wrong len) info. default as {}".format(g_def_discarded_pkt_rec_file_name))
parser.add_argument('--' + g_max_ts_key, default = g_def_max_ts, type = int,
                help = "the max timestamp value. valid value is considered between [0, max_ts_key]."
                       "deault as {}".format(g_def_max_ts))
parser.add_argument('--version', action = "version", version = "%(prog)s" + " " + g_version)

parser.add_argument('--' + g_dup_pkt_rec_file_opt_key, default = g_def_dup_pkt_rec_file_name,
        help = "file to record duplicate pkt info. default as {}".format(g_def_dup_pkt_rec_file_name))
parser.add_argument('--' + g_min_valid_pkt_len_key, default = g_def_min_valid_pkt_len, type = int,
        help = "the mininum len of packet that are taken as valid."
                "used as pcap filter. default as {}.".format(g_def_min_valid_pkt_len))
parser.add_argument('--' + g_expand_output_log_dgs_key, dest = g_expand_output_log_dgs_key, action = 'store_true',
        help = "expand lost dgs or not. if not expand, output is as 's~e lost' in one line;"
               " otherwise, each lost dg in one line")
parser.add_argument('--' + g_display_from_1st_pkt_key, dest = g_display_from_1st_pkt_key, action = 'store_true',
        help = "display result keys from the 1st pkt in pcapng file. by default, display from the pkt with start ts.")

parser.add_argument('--' + g_flush_cnt_key, default = g_def_flush_cnt, type = int,
        help = "assign an int number. output file is flushed every that number of dgs are processed."
               "increase this number may decrease process time but require more memory."
               " default as {}".format(g_def_flush_cnt))

cmd_args = vars(parser.parse_args())
g_pacp_file_name = cmd_args[g_pacp_file_opt_key]
g_output_file_name = cmd_args[g_output_file_opt_key]
g_expect_start_ts = cmd_args[g_expect_start_ts_key]
g_start_ts_find_time_int = cmd_args[g_start_ts_find_time_int_key]
g_start_ts_find_time_int_delta = timedelta(0, 0, g_start_ts_find_time_int * 1000) \
                                    if g_start_ts_find_time_int > 0 else timedelta(0, 0, 0)
g_start_ts_find_ts_int = cmd_args[g_start_ts_find_ts_int_key]
g_ts_overload_period = cmd_args[g_ts_overload_period_key]
g_ts_overload_period_delta = timedelta(0, 0, g_ts_overload_period * 1000) \
                                    if g_ts_overload_period > 0 else timedelta(0, 0, 0)
g_discarded_pkt_rec_file_name = cmd_args[g_discarded_pkt_rec_file_opt_key]
g_max_ts = cmd_args[g_max_ts_key]
g_max_ts_digits = len(str(g_max_ts))

g_dup_pkt_rec_file_name = cmd_args[g_dup_pkt_rec_file_opt_key]
g_min_valid_pkt_len = cmd_args[g_min_valid_pkt_len_key]

g_expand_ouput_lost_pkts = cmd_args[g_expand_output_log_dgs_key]
g_display_from_1st_pkt = cmd_args[g_display_from_1st_pkt_key]

g_flush_cnt = cmd_args[g_flush_cnt_key]

def print_time_point(tp, prompt = "", end_str = "", endl = "\n", tgt = [sys.stdout]):
    o_str = "{}{}{}".format(prompt, tp.strftime("%Y%m%d-%H:%M:%S.%f"), end_str)
    for o_f in tgt:
        print(o_str, end = endl, file = o_f)

def print_time_dura(td, prompt = "", end_str = "", endl = "\n", tgt = [sys.stdout]):
    dura_str = "{}{} days, {} seconds, {} us{}".format(prompt, td.days, td.seconds, td.microseconds, end_str)
    for o_file in tgt:
        print(dura_str, end = endl, file = o_file)

def print_elapsed_time(s, e, prompt = "time elapsed: ", end_str = "", endl = "\n", tgt = [sys.stdout]):
    dura = e - s
    elapsed_str = "{}{} days, {} seconds, {} us{}".format(prompt, dura.days, dura.seconds, dura.microseconds, end_str)
    for o_file in tgt:
        print(elapsed_str, end = endl, file = o_file)

print('{} is: {}'.format(g_pacp_file_opt_key, g_pacp_file_name))
print('{} is: {}'.format(g_output_file_opt_key, g_output_file_name))
print('{} is: {}'.format(g_discarded_pkt_rec_file_opt_key, g_discarded_pkt_rec_file_name))

g_pacp_display_filter='(udp) && (ip.len>={})'.format(g_min_valid_pkt_len)

# After the sync bytes, the header holds the command, opcode, size and timestamp.
PACKET_HEADER = Struct(">2xBBHI")
HEADER_HEX_LEN = PACKET_HEADER.size * 2
TS_HEX_LEN = 8


g_start_dt = datetime.datetime.now()
print_time_point(g_start_dt, "",  " start process")
print("\nprocessing...\n")

g_statistics_dict = \
{
    'total_pkt' : 0,
    'dup_pkt' : 0,
    'discarded_pkt(wrong_len)' : 0,
    'lost_pkt' : 0
}
g_discarded_pkt_rec_dict = \
{
    'fn' : g_discarded_pkt_rec_file_name,
    'header' : "|No.|ts|sniff_time|len|should_be_len|data|",
    'pkts' : [] #every item is a dict: {'should_be_len': 0, 'data': []}
}

def ts_is_valid(ts):
    return 0 <= ts <= g_max_ts


def set_start_ts():
    global g_start_ts
    first_pkt_ts = g_first_pkt_ts
    if ts_is_valid(g_start_ts) or first_pkt_ts not in g_packets_by_ts:
        return

    print("")
    print("first_pkt_ts is {}".format(first_pkt_ts))

    ts_int_f_pkt_ts = round_sub(first_pkt_ts, g_start_ts_find_ts_int) if g_start_ts_find_ts_int > 0 else first_pkt_ts
    while ts_int_f_pkt_ts not in g_packets_by_ts and ts_int_f_pkt_ts != first_pkt_ts:
        ts_int_f_pkt_ts = round_add(ts_int_f_pkt_ts, 1)
    print("ts_int_f_pkt_ts is {}".format(ts_int_f_pkt_ts))

    # Walk backwards in circular timestamp order from the first captured packet.
    ordered_ts = sorted(g_packets_by_ts)
    previous_idx = ordered_ts.index(first_pkt_ts) - 1
    time_int_f_pkt_ts = ordered_ts[previous_idx]
    if g_start_ts_find_time_int > 0:
        while time_int_f_pkt_ts != first_pkt_ts:
            first_in_group = g_packets_by_ts[time_int_f_pkt_ts][0]['sniff_time']
            if abs(first_in_group - g_first_pkt_time) <= g_start_ts_find_time_int_delta:
                break
            previous_idx = (previous_idx - 1) % len(ordered_ts)
            time_int_f_pkt_ts = ordered_ts[previous_idx]
    print("time_int_f_pkt_ts is {}".format(time_int_f_pkt_ts))

    if count_round_number(ts_int_f_pkt_ts, first_pkt_ts) >= count_round_number(time_int_f_pkt_ts, first_pkt_ts):
        g_start_ts = ts_int_f_pkt_ts
    else:
        g_start_ts = time_int_f_pkt_ts


def hex_digit_char_OR(c1, c2, capital = False):
    """
    c1 and c2 should be hex digtit char, e.g., '0', '1', 'a', 'B'.
    return value v is char,  ord(v) is c1 | c2. (c1 and c2 are first converted into digit and then OR)
    """
    letter_a = 'A' if capital else 'a'
    letter_f = 'F' if capital else 'A'

    d_c1 = ((ord(c1) - ord(letter_a) + 10) if (letter_a <= c1 and c1 <= letter_f) else (ord(c1) - ord('0')))
    d_c2 = ((ord(c2) - ord(letter_a) + 10) if (letter_a <= c2 and c2 <= letter_f) else (ord(c2) - ord('0')))
    ORed_d = d_c1 | d_c2

    if(10 <= ORed_d and ORed_d <= 15): v_ch = chr(ORed_d - 10 + ord(letter_a))
    else: v_ch = chr(ORed_d + ord('0'))
    return v_ch

def sep_hex_str(s_str, sep):
    """
    used for the following case:
        input s_str = '0123', sep = ','
        return '01,23'
    """
    s_len = len(s_str)
    byte_list = [s_str[idx*2 : (idx*2)+2] for idx in range(int(s_len /2))]
    if len(byte_list) * 2 != s_len: byte_list.append(s_str[s_len - 1])
    return sep.join(byte_list)

_g_lost_pkt_ts_arr = []
_g_cnt_idx = 0
def rec_pkt_data(ts = -1, packets = None, invalid_pkt_cnt = 0, d_str = "", rec_file = sys.stdout, flush_lost_pkts = False):
    global _g_lost_pkt_ts_arr
    global _g_cnt_idx 

    #print("首包编号\t首包时间\t时间戳\t包数量\t有效包数量\t合并后数据\t包编号列表", file = g_pkt_rec_file)

    def flush_lost_ts_arr():
        global _g_lost_pkt_ts_arr
        if len(_g_lost_pkt_ts_arr) == 0: return
        curr_i = 0
        while curr_i < len(_g_lost_pkt_ts_arr):
            curr_s = _g_lost_pkt_ts_arr[curr_i]
            tmp_i = 0
            while ((curr_i + tmp_i < len(_g_lost_pkt_ts_arr))
                    and (curr_s + tmp_i == _g_lost_pkt_ts_arr[curr_i + tmp_i])): tmp_i += 1
            curr_e = _g_lost_pkt_ts_arr[curr_i + tmp_i - 1]
            print("n.a.\tn.a.\t", file = rec_file, end = "")
            if curr_e == curr_s:
                print("{:0{}}(lost)".format(curr_s, g_max_ts_digits), file = rec_file)
            else: 
                print("{:0{}} ~ {:0{}}(lost)".format(curr_s, g_max_ts_digits, 
                                                     curr_e, g_max_ts_digits), file = rec_file)
            curr_i += tmp_i
        _g_lost_pkt_ts_arr.clear()

    if flush_lost_pkts:
        flush_lost_ts_arr()
        return

    if not packets: #lost
        if g_expand_ouput_lost_pkts:
            print("{:0{}}(lost)\t".format(ts, g_max_ts_digits), file = rec_file)
        else:
            _g_lost_pkt_ts_arr.append(ts)
        return

    flush_lost_ts_arr()

    first_pkt = packets[0]
    first_pkt_no = first_pkt['number']
    first_pkt_sniff_time_str = first_pkt['sniff_time'].strftime("%Y%m%d-%H:%M:%S.%f")
    pkt_ts = ts
    pkt_cnt = len(packets)
    valid_pkt_cnt = pkt_cnt - invalid_pkt_cnt
    data_str = first_pkt['info']['data_bytes'][:HEADER_HEX_LEN] + d_str
    sep_data_str = sep_hex_str(data_str, ' ')
    pkt_no_list = ','.join(pkt['number'] for pkt in packets)

    print("{}\t{}\t{:0{}}\t{}\t{}\t{}\t{}"
        .format(first_pkt_no, first_pkt_sniff_time_str, pkt_ts, g_max_ts_digits, pkt_cnt, valid_pkt_cnt, 
                sep_data_str, pkt_no_list),
         file = rec_file)
    _g_cnt_idx += 1
    if _g_cnt_idx >= g_flush_cnt:
        rec_file.flush()
        _g_cnt_idx = 0

_g_refresh_stat_point = 0
def refresh_stat():
    global _g_refresh_stat_point
    refresh_point_dt = datetime.datetime.now()
    print_time_point(refresh_point_dt, "\trefresh point {}: ".format(_g_refresh_stat_point))
    print_elapsed_time(g_start_dt, refresh_point_dt, "\t\ttime elapsed: ")
    _g_refresh_stat_point += 1

    if not g_packets_by_ts:
        print("\n\nNo valid pkt exist.!\n\n")
        g_capture_order.clear()
        return

    if not ts_is_valid(g_start_ts):
        set_start_ts()

    print("\nstart ts: {}\n".format(g_start_ts))

    s_ts = g_start_ts
    if not ts_is_valid(s_ts):
        print("\n\nError: start ts {} is not invalid!!!\n\n".format(s_ts))
        g_capture_order.clear()
        return

    start_idx = s_ts
    end_idx = round_sub(s_ts, 1)
    while (end_idx != s_ts) and (end_idx not in g_packets_by_ts):
        end_idx = round_sub(end_idx, 1)

    if g_display_from_1st_pkt:
        capture_order = list(g_capture_order)
        capt_idx = 0
        display_curr_idx = capture_order[capt_idx]
        display_end_idx = round_sub(display_curr_idx, 1)
        cared_idx_list = gen_round_range(start_idx, end_idx, g_max_ts + 1)
        idx_flag_marks = dict([(i, i) for i in cared_idx_list])
    else:
        display_curr_idx = start_idx
        display_end_idx = end_idx

    dbyte_pos = HEADER_HEX_LEN #not including ts
    while True:
        if not in_round_range(display_curr_idx, start_idx, end_idx, g_max_ts + 1, True, True):
            display_curr_idx = round_add(display_curr_idx, 1)
            continue

        group = g_packets_by_ts.get(display_curr_idx)
        d_str = ""
        invalid_pkt_cnt = 0
        discarded_pkts = dict([('should_be_len', 0), ('data', [])])
        if not group:
            g_statistics_dict['lost_pkt'] += 1
            g_statistics_dict['total_pkt'] += 1
        else:
            pkt_len = group[0]['info']['payload_size'] * 2 - TS_HEX_LEN #not including ts
            if len(group) > 1: #dup pkts exists
                pkt_cnt = len(group)
                g_statistics_dict['total_pkt'] += pkt_cnt 
                g_statistics_dict['dup_pkt'] += pkt_cnt 
                d_str = '0' * pkt_len
                for p_idx in range(pkt_cnt):
                    pkt = group[p_idx]
                    if pkt['info']['payload_size'] * 2 != (pkt_len + TS_HEX_LEN):
                        g_statistics_dict['discarded_pkt(wrong_len)'] += 1
                        discarded_pkts['data'].append(pkt)
                        invalid_pkt_cnt += 1
                    else:
                        #now merge data
                        d_str = ''.join(hex_digit_char_OR(d_str[i], pkt['info']['data_bytes'][dbyte_pos + i])
                                            for i in range(pkt_len))
                if len(discarded_pkts['data']) > 0:
                    discarded_pkts['should_be_len'] = pkt_len
                    g_discarded_pkt_rec_dict['pkts'].append(discarded_pkts)
            else: #single pkt
                pkt = group[0]
                d_str = pkt['info']['data_bytes'][dbyte_pos : dbyte_pos + pkt_len]
                g_statistics_dict['total_pkt'] += 1

        rec_pkt_data(display_curr_idx, group, invalid_pkt_cnt, d_str, g_pkt_rec_file)
        g_packets_by_ts.pop(display_curr_idx, None)

        if g_display_from_1st_pkt:
            if display_curr_idx in idx_flag_marks.keys(): del idx_flag_marks[display_curr_idx]

            capt_idx += 1
            if capt_idx >= len(capture_order):
                #all pkts in pcapng and neighbouring lost pkt are processed. process the remaings.
                for rem_idx in idx_flag_marks.keys():
                    g_statistics_dict['lost_pkt'] += 1
                    g_statistics_dict['total_pkt'] += 1
                    rec_pkt_data(rem_idx, None, 0, "", g_pkt_rec_file)
                rec_pkt_data(rec_file = g_pkt_rec_file, flush_lost_pkts = True)
                break
            else:
                display_curr_idx = capture_order[capt_idx]
        else:
            if display_end_idx == display_curr_idx: 
                rec_pkt_data(rec_file = g_pkt_rec_file, flush_lost_pkts = True)
                break
            display_curr_idx = round_add(display_curr_idx, 1)

    g_capture_order.clear()
####################################################################################################

try:
    g_pkt_rec_file = open(g_output_file_name, "w")
    print("首包编号\t首包时间\t时间戳\t包数量\t有效包数量\t合并后数据\t包编号列表", file = g_pkt_rec_file)
except IOError:
    print("Open output file " + g_output_file_name + " error.")
    sys.exit(-1)

g_start_ts = g_expect_start_ts
g_first_pkt_ts = None
g_first_pkt_time = None
g_packets_by_ts = {}
g_capture_order = {}

with closing(read_packets(g_pacp_file_name, g_pacp_display_filter, 0x82, PACKET_HEADER)) as packets:
    for number, sniff_t, (_, _, payload_size, ts), payload in packets:
        pkt = {
            'number': number,
            'sniff_time': sniff_t,
            'info': {'payload_size': payload_size, 'ts': ts, 'data_bytes': payload},
        }
        if g_display_from_1st_pkt:
            g_capture_order.setdefault(ts, None)

        if g_first_pkt_ts is None:
            g_first_pkt_ts = ts
            g_first_pkt_time = sniff_t

        #check ts overload
        if (g_ts_overload_period > 0) and (sniff_t - g_first_pkt_time > g_ts_overload_period_delta):
            refresh_stat()

        g_packets_by_ts.setdefault(ts, []).append(pkt)


print("\nNo more pkts.\n")

refresh_stat()

print("", file = g_pkt_rec_file)
for k, v in g_statistics_dict.items(): 
    print(k + ": " + str(v))
    print(k + ": " + str(v), file = g_pkt_rec_file)

g_end_dt = datetime.datetime.now()
print_time_point(g_end_dt, "\n", " end process.")
print_elapsed_time(g_start_dt, g_end_dt, "\ntime elapsed: ", "", tgt = [g_pkt_rec_file, sys.stdout])
print("\n\n(" + g_app_name + " " + g_version + ")", file = g_pkt_rec_file)
print("\n\n(" + g_app_name + " " + g_version + ")")

g_pkt_rec_file.close()

if len(g_discarded_pkt_rec_dict['pkts']) > 0:
    disc_pkt_rec_f = open(g_discarded_pkt_rec_dict['fn'], "w")
    if(None == disc_pkt_rec_f):
        print("\n\nthere are some discared pkts, but open {} error, so output the contens to screen only...".
                format(g_discarded_pkt_rec_dict['fn']))
        disc_pkt_rec_f = sys.stdout

    #'header' : "|No.|ts|sniff_time|len|should_be_len|data|",
    print(g_discarded_pkt_rec_dict['header'], file = disc_pkt_rec_f)
    for pkt_list in g_discarded_pkt_rec_dict['pkts']:
        should_be_len = pkt_list['should_be_len']
        for pkt in pkt_list['data']:
            sn_time_str = pkt['sniff_time'].strftime("%Y%m%d-%H:%M:%S.%f")
            pkt_len = pkt['info']['payload_size'] - TS_HEX_LEN #not including ts
            data_str = sep_hex_str(pkt['info']['data_bytes'], ' ')
            print("|{}|{:0{}}|{}|{}|{}|{}|".format(pkt['number'], pkt['info']['ts'], g_max_ts_digits,
                                                  sn_time_str, pkt_len, should_be_len, data_str),
                  file = disc_pkt_rec_f)
        print("", file = disc_pkt_rec_f)

    if(not(disc_pkt_rec_f is sys.stdout)): disc_pkt_rec_f.close()

print("\nFinished. Please check the result file: " + g_output_file_name)
