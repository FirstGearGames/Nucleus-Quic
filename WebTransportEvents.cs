using System;
using System.Collections.Generic;
using CodeBoost.Performance;
using Nucleus.Transports;

namespace Nucleus.Integrations.Unity.Transports
{
    /// <summary>
    /// The sessions opening, the packets arriving and the sessions closing for one socket, queued from whichever thread learned of them and
    /// drained on the network loop thread.
    /// </summary>
    /// <remarks>
    /// MsQuic reports everything on its own worker threads, so the queue is locked. It is a plain Queue behind a lock rather than a
    /// ConcurrentQueue, which allocates a new segment every few dozen enqueues. Each session's queued packets are counted under the same
    /// lock, so a session can be held to what it may queue before the network loop reads it.
    /// </remarks>
    internal sealed class WebTransportEvents
    {
        /// <summary>
        /// Guards <see cref="_queuedEvents"/>.
        /// </summary>
        private readonly object _lock = new();
        /// <summary>
        /// The events not yet drained, oldest first.
        /// </summary>
        private readonly Queue<WebTransportEvent> _queuedEvents = new();

        /// <summary>
        /// Queues a session having opened.
        /// </summary>
        /// <param name="webTransportSession">The session.</param>
        internal void EnqueueOpened(WebTransportSession webTransportSession) => Enqueue(new(WebTransportEventType.Opened, webTransportSession, default, Channel.Unreliable));

        /// <summary>
        /// Queues a packet having arrived, however many its session already has queued.
        /// </summary>
        /// <param name="webTransportSession">The session it arrived on.</param>
        /// <param name="payload">The packet, over an array rented from <see cref="TrackedArrayPool{T0}"/> which the queue now owns.</param>
        /// <param name="channel">The channel it arrived on.</param>
        /// <remarks>For a session read on the network loop thread itself, whose queue is drained in the same pass it is filled.</remarks>
        internal void EnqueueReceived(WebTransportSession webTransportSession, ArraySegment<byte> payload, Channel channel) => TryEnqueueReceived(webTransportSession, payload, channel, int.MaxValue);

        /// <summary>
        /// Queues a packet having arrived, unless its session already has as many queued as it may hold.
        /// </summary>
        /// <param name="webTransportSession">The session it arrived on.</param>
        /// <param name="payload">The packet, over an array rented from <see cref="TrackedArrayPool{T0}"/> which the queue owns once it is queued.</param>
        /// <param name="channel">The channel it arrived on.</param>
        /// <param name="maximumQueuedPacketCount">The most packets the session may have queued before this one.</param>
        /// <returns>True when the packet was queued; false when the session already holds as many as it may, and the caller keeps the array.</returns>
        internal bool TryEnqueueReceived(WebTransportSession webTransportSession, ArraySegment<byte> payload, Channel channel, int maximumQueuedPacketCount)
        {
            lock (_lock)
            {
                if (webTransportSession.QueuedPacketCount >= maximumQueuedPacketCount)
                    return false;

                webTransportSession.QueuedPacketCount++;
                _queuedEvents.Enqueue(new(WebTransportEventType.Received, webTransportSession, payload, channel));
            }

            return true;
        }

        /// <summary>
        /// Queues a session having closed.
        /// </summary>
        /// <param name="webTransportSession">The session.</param>
        internal void EnqueueClosed(WebTransportSession webTransportSession) => Enqueue(new(WebTransportEventType.Closed, webTransportSession, default, Channel.Unreliable));

        /// <summary>
        /// Takes the oldest event.
        /// </summary>
        /// <param name="webTransportEvent">The event taken.</param>
        /// <returns>True when there was one.</returns>
        internal bool TryDequeue(out WebTransportEvent webTransportEvent)
        {
            lock (_lock)
            {
                if (!_queuedEvents.TryDequeue(out webTransportEvent))
                    return false;

                if (webTransportEvent.Type is WebTransportEventType.Received)
                    webTransportEvent.Session.QueuedPacketCount--;

                return true;
            }
        }

        /// <summary>
        /// Drops every queued event, handing each packet's array back.
        /// </summary>
        internal void Clear()
        {
            while (TryDequeue(out WebTransportEvent webTransportEvent))
            {
                if (webTransportEvent.Payload.Array is not null)
                    TrackedArrayPool<byte>.Return(webTransportEvent.Payload.Array);
            }
        }

        /// <summary>
        /// Queues an event.
        /// </summary>
        /// <param name="webTransportEvent">The event.</param>
        private void Enqueue(in WebTransportEvent webTransportEvent)
        {
            lock (_lock)
                _queuedEvents.Enqueue(webTransportEvent);
        }
    }

    /// <summary>
    /// What happened to a session.
    /// </summary>
    internal enum WebTransportEventType : byte
    {
        /// <summary>
        /// The session has opened and can carry packets both ways.
        /// </summary>
        Opened = 0,
        /// <summary>
        /// A packet has arrived.
        /// </summary>
        Received = 1,
        /// <summary>
        /// The session has closed, by either side or by a timeout.
        /// </summary>
        Closed = 2,
    }

    /// <summary>
    /// One queued event.
    /// </summary>
    internal readonly struct WebTransportEvent
    {
        /// <summary>
        /// What happened.
        /// </summary>
        public readonly WebTransportEventType Type;
        /// <summary>
        /// The session it happened to.
        /// </summary>
        public readonly WebTransportSession Session;
        /// <summary>
        /// The packet that arrived, over an array rented from <see cref="TrackedArrayPool{T0}"/>, for <see cref="WebTransportEventType.Received"/>.
        /// </summary>
        public readonly ArraySegment<byte> Payload;
        /// <summary>
        /// The channel the packet arrived on, for <see cref="WebTransportEventType.Received"/>.
        /// </summary>
        public readonly Channel Channel;

        /// <summary>
        /// Creates a new instance.
        /// </summary>
        /// <param name="webTransportEventType">What happened.</param>
        /// <param name="webTransportSession">The session it happened to.</param>
        /// <param name="payload">The packet that arrived, or default.</param>
        /// <param name="channel">The channel the packet arrived on.</param>
        public WebTransportEvent(WebTransportEventType webTransportEventType, WebTransportSession webTransportSession, ArraySegment<byte> payload, Channel channel)
        {
            Type = webTransportEventType;
            Session = webTransportSession;
            Payload = payload;
            Channel = channel;
        }
    }
}
