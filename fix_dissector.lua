-- FIX Protocol Dissector for Wireshark
-- Financial Information eXchange Protocol
-- Based on analysis of real FIX traffic and FIX Latest as of EP284 specification

-- Create protocol object
local fix_proto = Proto("fix_custom", "FIX Protocol (Custom)")

-- Define protocol fields
local fields = fix_proto.fields
fields.begin_string = ProtoField.string("fix_custom.begin_string", "BeginString (8)", base.ASCII)
fields.body_length = ProtoField.uint32("fix_custom.body_length", "BodyLength (9)", base.DEC)
fields.msg_type = ProtoField.string("fix_custom.msg_type", "MsgType (35)", base.ASCII)
fields.sender_comp_id = ProtoField.string("fix_custom.sender_comp_id", "SenderCompID (49)", base.ASCII)
fields.target_comp_id = ProtoField.string("fix_custom.target_comp_id", "TargetCompID (56)", base.ASCII)
fields.msg_seq_num = ProtoField.uint32("fix_custom.msg_seq_num", "MsgSeqNum (34)", base.DEC)
fields.sending_time = ProtoField.string("fix_custom.sending_time", "SendingTime (52)", base.ASCII)
fields.encrypt_method = ProtoField.uint32("fix_custom.encrypt_method", "EncryptMethod (98)", base.DEC)
fields.heartbt_int = ProtoField.uint32("fix_custom.heartbt_int", "HeartBtInt (108)", base.DEC)
fields.default_appl_ver_id = ProtoField.string("fix_custom.default_appl_ver_id", "DefaultApplVerID (1137)", base.ASCII)
fields.test_req_id = ProtoField.string("fix_custom.test_req_id", "TestReqID (112)", base.ASCII)
fields.cl_ord_id = ProtoField.string("fix_custom.cl_ord_id", "ClOrdID (11)", base.ASCII)
fields.order_id = ProtoField.string("fix_custom.order_id", "OrderID (37)", base.ASCII)
fields.exec_id = ProtoField.string("fix_custom.exec_id", "ExecID (17)", base.ASCII)
fields.symbol = ProtoField.string("fix_custom.symbol", "Symbol (55)", base.ASCII)
fields.side = ProtoField.uint32("fix_custom.side", "Side (54)", base.DEC)
fields.order_qty = ProtoField.double("fix_custom.order_qty", "OrderQty (38)")
fields.price = ProtoField.double("fix_custom.price", "Price (44)")
fields.ord_type = ProtoField.uint32("fix_custom.ord_type", "OrdType (40)", base.DEC)
fields.exec_type = ProtoField.string("fix_custom.exec_type", "ExecType (150)", base.ASCII)
fields.ord_status = ProtoField.string("fix_custom.ord_status", "OrdStatus (39)", base.ASCII)
fields.checksum = ProtoField.string("fix_custom.checksum", "CheckSum (10)", base.ASCII)
fields.field_tag = ProtoField.uint32("fix_custom.field_tag", "Tag", base.DEC)
fields.field_value = ProtoField.string("fix_custom.field_value", "Value", base.ASCII)

-- FIX field separator (SOH - Start of Header, ASCII 0x01)
local SOH = "\001"

-- Message type descriptions (from FIX Latest as of EP284)
local msg_types = {
    ["0"] = "Heartbeat",
    ["1"] = "Test Request",
    ["2"] = "Resend Request",
    ["3"] = "Reject",
    ["4"] = "Sequence Reset",
    ["5"] = "Logout",
    ["A"] = "Logon",
    ["D"] = "New Order Single",
    ["8"] = "Execution Report",
    ["9"] = "Order Cancel Reject",
    ["F"] = "Order Cancel Request",
    ["G"] = "Order Cancel/Replace Request",
    ["H"] = "Order Status Request",
    ["E"] = "New Order List",
    ["K"] = "List Cancel Request",
    ["L"] = "List Execute",
    ["M"] = "List Status Request",
    ["N"] = "List Status",
    ["Q"] = "Order Mass Cancel Request",
    ["r"] = "Order Mass Cancel Report",
    ["s"] = "New Order Cross",
    ["t"] = "Cross Order Cancel/Replace Request",
    ["u"] = "Cross Order Cancel Request"
}

-- Side values
local side_values = {
    [1] = "Buy",
    [2] = "Sell",
    [3] = "Buy minus",
    [4] = "Sell plus",
    [5] = "Sell short",
    [6] = "Sell short exempt",
    [7] = "Undisclosed",
    [8] = "Cross",
    [9] = "Cross short"
}

-- Order type values
local ord_type_values = {
    [1] = "Market",
    [2] = "Limit",
    [3] = "Stop",
    [4] = "Stop limit",
    [5] = "Market on close",
    [6] = "With or without",
    [7] = "Limit or better",
    [8] = "Limit with or without",
    [9] = "On basis",
    ["A"] = "On close",
    ["B"] = "Limit on close",
    ["C"] = "Forex market",
    ["D"] = "Previously quoted",
    ["E"] = "Previously indicated",
    ["F"] = "Forex limit",
    ["G"] = "Forex swap",
    ["H"] = "Forex previously quoted",
    ["I"] = "Funari",
    ["J"] = "Market if touched",
    ["K"] = "Market with left over as limit",
    ["L"] = "Previous fund valuation point",
    ["M"] = "Next fund valuation point",
    ["P"] = "Pegged"
}

-- Execution type values
local exec_type_values = {
    ["0"] = "New",
    ["3"] = "Done for day",
    ["4"] = "Canceled",
    ["5"] = "Replaced",
    ["6"] = "Pending Cancel",
    ["7"] = "Stopped",
    ["8"] = "Rejected",
    ["9"] = "Suspended",
    ["A"] = "Pending New",
    ["B"] = "Calculated",
    ["C"] = "Expired",
    ["D"] = "Restated",
    ["E"] = "Pending Replace",
    ["F"] = "Trade",
    ["G"] = "Trade Correct",
    ["H"] = "Trade Cancel",
    ["I"] = "Order Status"
}

-- Parse FIX field (tag=value format)
local function parse_fix_field(data, offset)
    local tag_start = offset
    local equals_pos = data:find("=", tag_start, true)
    if not equals_pos then return nil end

    local soh_pos = data:find(SOH, equals_pos, true)
    if not soh_pos then return nil end

    local tag = data:sub(tag_start, equals_pos - 1)
    local value = data:sub(equals_pos + 1, soh_pos - 1)

    return tag, value, soh_pos + 1
end

-- Main dissector function
function fix_proto.dissector(buffer, pinfo, tree)
    local length = buffer:len()
    if length == 0 then return end

    -- Convert buffer to string for parsing
    local data = buffer():string()

    -- Check if this looks like a FIX message (starts with 8=FIX or 8=FIXT)
    if not (data:match("^8=FIX") or data:match("^8=FIXT")) then return end

    pinfo.cols.protocol = fix_proto.name

    -- Create protocol tree
    local subtree = tree:add(fix_proto, buffer(), "FIX Protocol")

    local offset = 1
    local msg_type_value = nil

    -- Parse all fields
    while offset <= length do
        local tag, value, next_offset = parse_fix_field(data, offset)
        if not tag then break end

        local field_length = next_offset - offset
        local field_buffer = buffer(offset - 1, field_length)

        -- Add field to tree based on tag
        if tag == "8" then
            subtree:add(fields.begin_string, field_buffer, value)
        elseif tag == "9" then
            subtree:add(fields.body_length, field_buffer, tonumber(value))
        elseif tag == "35" then
            msg_type_value = value
            local msg_desc = msg_types[value] or "Unknown"
            subtree:add(fields.msg_type, field_buffer, value .. " (" .. msg_desc .. ")")
            pinfo.cols.info = "FIX " .. msg_desc
        elseif tag == "49" then
            subtree:add(fields.sender_comp_id, field_buffer, value)
        elseif tag == "56" then
            subtree:add(fields.target_comp_id, field_buffer, value)
        elseif tag == "34" then
            subtree:add(fields.msg_seq_num, field_buffer, tonumber(value))
        elseif tag == "52" then
            subtree:add(fields.sending_time, field_buffer, value)
        elseif tag == "98" then
            local encrypt_desc = value == "0" and " (None)" or ""
            subtree:add(fields.encrypt_method, field_buffer, tonumber(value))
        elseif tag == "108" then
            subtree:add(fields.heartbt_int, field_buffer, tonumber(value))
        elseif tag == "1137" then
            subtree:add(fields.default_appl_ver_id, field_buffer, value)
        elseif tag == "112" then
            subtree:add(fields.test_req_id, field_buffer, value)
        elseif tag == "11" then
            subtree:add(fields.cl_ord_id, field_buffer, value)
        elseif tag == "37" then
            subtree:add(fields.order_id, field_buffer, value)
        elseif tag == "17" then
            subtree:add(fields.exec_id, field_buffer, value)
        elseif tag == "55" then
            subtree:add(fields.symbol, field_buffer, value)
        elseif tag == "54" then
            local side_desc = side_values[tonumber(value)] or "Unknown"
            subtree:add(fields.side, field_buffer, tonumber(value)):append_text(" (" .. side_desc .. ")")
        elseif tag == "38" then
            subtree:add(fields.order_qty, field_buffer, tonumber(value))
        elseif tag == "44" then
            subtree:add(fields.price, field_buffer, tonumber(value))
        elseif tag == "40" then
            local ord_type_desc = ord_type_values[tonumber(value)] or "Unknown"
            subtree:add(fields.ord_type, field_buffer, tonumber(value)):append_text(" (" .. ord_type_desc .. ")")
        elseif tag == "150" then
            local exec_desc = exec_type_values[value] or "Unknown"
            subtree:add(fields.exec_type, field_buffer, value):append_text(" (" .. exec_desc .. ")")
        elseif tag == "39" then
            subtree:add(fields.ord_status, field_buffer, value)
        elseif tag == "10" then
            subtree:add(fields.checksum, field_buffer, value)
        else
            -- Generic field with tag description
            local field_tree = subtree:add(field_buffer, "Tag " .. tag .. " = " .. value)
            field_tree:add(fields.field_tag, field_buffer, tonumber(tag))
            field_tree:add(fields.field_value, field_buffer, value)
        end

        offset = next_offset
    end

    -- Set protocol column info if we found message type
    if msg_type_value then
        local msg_desc = msg_types[msg_type_value] or "Unknown"
        pinfo.cols.info = "FIX " .. msg_desc .. " (Type: " .. msg_type_value .. ")"
    else
        pinfo.cols.info = "FIX Message"
    end
end

-- Register protocol dissector
-- Register on port 11001 (as seen in the sample pcap)
local tcp_port = DissectorTable.get("tcp.port")
tcp_port:add(11001, fix_proto)

-- Enable for manual "Decode As..." usage
tcp_port:add(0, fix_proto)