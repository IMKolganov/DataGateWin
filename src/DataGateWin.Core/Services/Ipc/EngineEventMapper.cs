using DataGateWin.Models.Ipc;

namespace DataGateWin.Services.Ipc;

public static class EngineEventMapper
{
    public static EngineEvent? Map(DataGateWin.Models.Ipc.IpcEvent ev)
    {
        if (string.IsNullOrWhiteSpace(ev.Type))
            return null;

        if (ev.Type.Equals("Log", StringComparison.OrdinalIgnoreCase))
        {
            var line = ev.Payload?["line"]?.ToString();
            if (string.IsNullOrWhiteSpace(line))
                return null;

            return new EngineEvent { Kind = EngineEventKind.Log, Message = line };
        }

        if (ev.Type.Equals("StateChanged", StringComparison.OrdinalIgnoreCase))
        {
            return new EngineEvent
            {
                Kind = EngineEventKind.StateChanged,
                State = ev.Payload?["state"]?.ToString()
            };
        }

        if (ev.Type.Equals("Connected", StringComparison.OrdinalIgnoreCase))
        {
            return new EngineEvent
            {
                Kind = EngineEventKind.Connected,
                Ip = ev.Payload?["vpnIpv4"]?.ToString()
            };
        }

        if (ev.Type.Equals("Disconnected", StringComparison.OrdinalIgnoreCase))
        {
            return new EngineEvent
            {
                Kind = EngineEventKind.Disconnected,
                Reason = ev.Payload?["reason"]?.ToString()
            };
        }

        if (ev.Type.Equals("Traffic", StringComparison.OrdinalIgnoreCase))
        {
            if (!Guid.TryParse(ev.Payload?["sessionId"]?.ToString(), out var sessionId))
                return null;

            return new EngineEvent
            {
                Kind = EngineEventKind.Traffic,
                SessionId = sessionId,
                BytesIn = long.TryParse(ev.Payload?["bytesIn"]?.ToString(), out var bytesIn) ? bytesIn : 0,
                BytesOut = long.TryParse(ev.Payload?["bytesOut"]?.ToString(), out var bytesOut) ? bytesOut : 0,
                IsFinal = bool.TryParse(ev.Payload?["final"]?.ToString(), out var final) && final,
            };
        }

        if (ev.Type.Equals("Error", StringComparison.OrdinalIgnoreCase))
        {
            return new EngineEvent
            {
                Kind = EngineEventKind.Error,
                Code = ev.Payload?["code"]?.ToString(),
                Message = ev.Payload?["message"]?.ToString()
            };
        }

        return new EngineEvent { Kind = EngineEventKind.Other, RawType = ev.Type };
    }
}