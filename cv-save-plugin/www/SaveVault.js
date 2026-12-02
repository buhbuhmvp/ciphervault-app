module.exports = {
    save: (fileName, mime, base64, ok, err) => {
        cordova.exec(ok || function () {}, err || function () {}, 'SaveVault', 'save', [fileName, mime, base64]);
    }
};
