-- 正文先到期时仍保留索引属性；不为该对象返回可解密的密钥。
SELECT object.storage_operation_id,
       CASE WHEN object.state='COMMITTED' AND object.expires_at_ms>$5 THEN object.wrapped_dek END,
       generation.generation_id,
       jsonb_build_object('metadataOnly',true,'firstFrame',event.first_frame,
                          'endFrameExclusive',event.end_frame_exclusive,'reason',event.reason)
FROM recording_media_objects AS object
JOIN recording_generations AS generation USING(generation_id)
JOIN data.actor_recordings AS recording USING(recording_id)
JOIN recording_audit_events AS event USING(object_id)
WHERE recording.recording_id=$1 AND recording.user_id=$2 AND object.object_id=$3 AND event.ordinal=$4
  AND event.metadata_expires_at_ms>$5 AND generation.tombstoned_at_ms IS NULL
