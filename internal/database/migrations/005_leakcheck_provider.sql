-- HIBP (de pago) se sustituye por LeakCheck (API pública gratuita).
-- Se conserva 'hibp' como alias legado para no romper escaneos históricos ni clientes antiguos.

ALTER TABLE scans DROP CONSTRAINT IF EXISTS scans_provider_check;

ALTER TABLE scans ADD CONSTRAINT scans_provider_check CHECK (provider IN ('leakcheck', 'hibp', 'shodan', 'virustotal'));

UPDATE scans SET provider = 'leakcheck' WHERE provider = 'hibp';

UPDATE findings SET provider = 'leakcheck' WHERE provider = 'hibp';
