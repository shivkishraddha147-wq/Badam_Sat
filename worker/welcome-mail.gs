/*
  House of Games: welcome email sender (Google Apps Script).
  Paste this whole file into a new Apps Script project signed in as gappagames147@gmail.com.
  Project Settings > Script properties: add MAIL_SECRET = a long random text (same value goes into the Worker).
  Deploy > New deployment > Web app > Execute as: Me, Who has access: Anyone. Copy the Web app URL.
*/
function doPost(e) {
  try {
    var d = JSON.parse(e.postData.contents);
    var secret = PropertiesService.getScriptProperties().getProperty("MAIL_SECRET");
    if (!secret || d.secret !== secret) return out("denied");
    var to = String(d.to || "");
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(to)) return out("bad");
    var name = String(d.name || "there").replace(/[^A-Za-z0-9\u00C0-\u024F\u0900-\u097F \-']/g, "").slice(0, 20).trim() || "there";
    var link = "https://shivkishraddha147-wq.github.io/Badam_Sat/";
    var text = "Hi " + name + ",\n\nWelcome to House of Games! Your account is ready.\n\n" +
      "Play card, board and party games with friends in a private room:\n" +
      "1. Pick a game and create a room.\n2. Share the room code, link or QR code.\n3. Add friends from the menu with your friend code, then chat and invite them any time.\n\n" +
      "Open the game: " + link + "\n\nNeed help? Open Help and FAQ in the app menu, or just reply to this email.\n\nHave fun!\nTeam House of Games";
    var html = '<div style="font-family:Arial,sans-serif;max-width:480px;margin:auto;color:#2b2218">' +
      '<h2 style="color:#8a4b12">Welcome to House of Games, ' + name + '!</h2>' +
      '<p>Your account is ready. Play card, board and party games with friends in a private room.</p>' +
      '<ol><li>Pick a game and create a room.</li><li>Share the room code, link or QR code.</li><li>Add friends from the menu with your friend code, then chat and invite them any time.</li></ol>' +
      '<p><a href="' + link + '" style="display:inline-block;background:#8a4b12;color:#fff;padding:10px 18px;border-radius:8px;text-decoration:none">Open the game</a></p>' +
      '<p style="font-size:13px;color:#6b5b45">Need help? Open Help and FAQ in the app menu, or reply to this email.</p>' +
      '<p>Have fun!<br>Team House of Games</p></div>';
    GmailApp.sendEmail(to, "Welcome to House of Games", text, { name: "House of Games", htmlBody: html });
    return out("ok");
  } catch (err) { return out("error"); }
}
function out(s) { return ContentService.createTextOutput(s); }
